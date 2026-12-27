// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "installerservice.h"

#include "layout.h"

#include "base/event_loop.h"
#include "base/file.h"
#include "base/logging.h"
#include "base/strings.h"

#include <algorithm>
#include <filesystem>
#include <map>
#include <tuple>

namespace dbus = cutefish::base::dbus;
namespace strings = cutefish::base::strings;

// The names this service answers with, taken from the header the test reads the
// shipped policy against, so an error cannot be renamed in one place alone.
using installer::kErrorBadCall;
using installer::kErrorBusy;
using installer::kErrorDenied;
using installer::kErrorNotConfirmed;
using installer::kMessageBadCall;
using installer::kMessageNotConfirmed;

static const cutefish::base::LogCategory kLog("cutefish.installer");

// The polkit action whose defaults decide whether anyone is asked. Named once,
// from the header the test reads the shipped policy against, so the string the
// service checks cannot drift from the string the policy file declares.
static constexpr const char* kAction = installer::kInstallAction;

// polkit's Subject: a kind and its details.
using PolkitSubject = std::tuple<std::string, dbus::VariantMap>;

// A name the live image's system accounts already take.
static bool isSystemAccount(const std::string& name)
{
    const std::optional<std::string> passwd = cutefish::base::file::read("/etc/passwd");
    if (!passwd)
        return false;
    for (const std::string& line : strings::split(*passwd, '\n')) {
        const std::vector<std::string> fields = strings::split(line, ':');
        if (fields.size() < 3 || fields[0] != name)
            continue;
        const std::optional<unsigned> uid = strings::toNumber<unsigned>(fields[2]);
        return !uid || *uid < 1000 || *uid == 65534;
    }
    return false;
}

InstallerService::InstallerService(Settings settings)
    : m_settings(std::move(settings))
{
    m_idleTimer.setSingleShot(true);
    m_idleTimer.setInterval(std::chrono::seconds(60));
    m_idleTimer.onTimeout = [this] {
        if (!m_running && !m_authorizing && onIdle)
            onIdle();
    };
    m_idleTimer.start();
}

InstallerService::~InstallerService()
{
    if (m_thread.joinable())
        m_thread.join();
}

bool InstallerService::exportTo(dbus::Connection* bus)
{
    m_bus = bus;
    m_keepAwake = std::make_unique<KeepAwake>(bus);
    m_object = std::make_unique<dbus::Object>(bus, installer::kPath, installer::kInterface);
    m_object->addMethod(
            "GetDisks",
            [this] {
                m_idleTimer.start();
                std::vector<dbus::VariantMap> list;
                for (const Disk& disk : disks()) {
                    list.push_back({
                            {"path", dbus::Variant(disk.path)},
                            {"model", dbus::Variant(disk.model)},
                            {"size", dbus::Variant(disk.size)},
                            {"removable", dbus::Variant(disk.removable)},
                    });
                }
                return list;
            },
            {{}, {"disks"}});
    m_object->addMethod(
            "GetLayout", "s", "a{sv}", [this](dbus::MethodCall& call) { getLayout(call); }, {{"disk"}, {"layout"}});
    m_object->addMethod(
            "GetFileSystems",
            [this] {
                m_idleTimer.start();
                return availableFileSystems();
            },
            {{}, {"types"}});
    m_object->addMethod(
            "ConfirmErase", "a{sv}b", "ssb", [this](dbus::MethodCall& call) { confirmErase(call); },
            {{"options", "acknowledge"}, {"confirm", "warning", "erases"}});
    m_object->addMethod(
            "CancelConfirmation", "s", "b", [this](dbus::MethodCall& call) { cancelConfirmation(call); },
            {{"confirm"}, {"cancelled"}});
    m_object->addMethod(
            "Install", "a{sv}s", "", [this](dbus::MethodCall& call) { install(call); },
            {{"options", "confirm"}, {}});
    m_object->addProperty("Running", [this] { return m_running; });
    m_object->addSignal("Progress", "sd", {"stage", "fraction"});
    m_object->addSignal("Finished", "bs", {"success", "error"});
    return m_object->publish();
}

std::vector<Disk> InstallerService::disks() const
{
    if (m_settings.testDisks.empty())
        return listDisks("/sys", diskOfMount(m_settings.paths.medium));
    std::vector<Disk> disks;
    for (const std::string& path : m_settings.testDisks) {
        Disk disk;
        disk.path = path;
        disk.model = "Test disk";
        const std::string name = path.substr(path.rfind('/') + 1);
        const std::optional<uint64_t> sectors = strings::toNumber<uint64_t>(
                cutefish::base::file::read("/sys/block/" + name + "/size").value_or(""));
        disk.size = sectors.value_or(0) * 512;
        disks.push_back(disk);
    }
    return disks;
}

void InstallerService::getLayout(dbus::MethodCall& call)
{
    m_idleTimer.start();
    std::string disk;
    // The read has to be believed before its value is used: a call whose body
    // is not a string leaves `disk` empty, and answering that the empty name is
    // not a disk blames the caller's content for a message that never decoded.
    if (!call.read(disk)) {
        CF_WARNING(kLog) << "cutefish-installer: GetLayout call could not be read as \"s\""
                         << " from" << call.message().sender();
        call.replyError(kErrorBadCall, kMessageBadCall);
        return;
    }
    const std::vector<Disk> disks = this->disks();
    const bool offered = std::any_of(disks.begin(), disks.end(), [&disk](const Disk& entry) { return entry.path == disk; });
    const std::optional<installer::DiskLayout> layout = offered ? layoutOf(disk) : std::nullopt;
    if (!layout) {
        call.replyError("org.freedesktop.DBus.Error.InvalidArgs", "Not a disk the system can be installed on: " + disk);
        return;
    }
    call.reply(installer::toMap(*layout));
}

// A disk's table, from where the settings say to read it.
std::optional<installer::DiskLayout> InstallerService::layoutOf(const std::string& disk) const
{
    if (m_settings.readLayout)
        return m_settings.readLayout(disk);
    return readLayout(disk);
}

// What the plan would do to what is already on the disk, in the words and the
// shape the confirmation is bound to.
installer::Destruction InstallerService::destructionOf(const installer::Options& options,
                                                       const installer::PartitionPlan& plan) const
{
    installer::Destruction destruction;
    destruction.disk = options.disk;
    destruction.encrypted = !options.encryptionPassword.empty();
    // Without a plan the whole disk is written; with one, a new table is just as
    // final, and so is every partition that is deleted or formatted.
    destruction.wholeDisk = options.partitioning.empty() || plan.hasNewTable();
    destruction.partitions = plan.erasedPartitions();
    for (const Disk& entry : disks()) {
        if (entry.path == options.disk)
            destruction.diskSize = entry.size;
    }
    return destruction;
}

void InstallerService::confirmErase(dbus::MethodCall& call)
{
    m_idleTimer.start();

    dbus::VariantMap map;
    bool acknowledged = false;
    if (!call.read(map, acknowledged)) {
        CF_WARNING(kLog) << "cutefish-installer: ConfirmErase call could not be read as \"a{sv}b\""
                         << " from" << call.message().sender();
        call.replyError(kErrorBadCall, kMessageBadCall);
        return;
    }
    const std::optional<installer::Options> options = installer::optionsFromMap(map);
    if (!options) {
        call.replyError("org.freedesktop.DBus.Error.InvalidArgs", "Incomplete options");
        return;
    }
    // Asking what an installation would destroy is not the same as agreeing to
    // destroy it, and the two must not be confused in a log or by the gate. The
    // words come from here because this is the end that reads the disk: an
    // installer window that wrote its own warning would be guessing at what it
    // is about to erase. What is withheld is the confirmation, not the answer.
    if (m_running || m_authorizing) {
        call.replyError(kErrorBusy, "An installation is running");
        return;
    }

    installer::PartitionPlan plan;
    if (const std::string problem = checkOptions(*options, &plan); !problem.empty()) {
        call.replyError("org.freedesktop.DBus.Error.InvalidArgs", problem);
        return;
    }
    const installer::Destruction destruction = destructionOf(*options, plan);
    if (!acknowledged) {
        CF_INFO(kLog) << "cutefish-installer: asked what an installation on" << destruction.disk
                      << "would destroy; nothing is confirmed" << call.message().sender();
        call.reply(std::string(), destruction.warning(), destruction.destroysData());
        return;
    }
    if (!destruction.destroysData()) {
        // Nothing is lost, so there is nothing to confirm; the empty token says
        // so, and Install takes it without a second thought.
        call.reply(std::string(), destruction.warning(), false);
        return;
    }
    const std::optional<std::string> token =
            m_gate.issue(call.message().sender(), destruction.fingerprint());
    if (!token) {
        CF_WARNING(kLog) << "cutefish-installer: no randomness for a confirmation, so nothing can be erased";
        call.replyError(kErrorNotConfirmed, "The service cannot be given a confirmation to work from.");
        return;
    }
    CF_WARNING(kLog) << "cutefish-installer: erasure of" << destruction.disk
                     << "confirmed in advance:" << destruction.warning();
    call.reply(*token, destruction.warning(), true);
}

void InstallerService::cancelConfirmation(dbus::MethodCall& call)
{
    m_idleTimer.start();
    std::string token;
    if (!call.read(token)) {
        CF_WARNING(kLog) << "cutefish-installer: CancelConfirmation call could not be read as \"s\""
                         << " from" << call.message().sender();
        call.replyError(kErrorBadCall, kMessageBadCall);
        return;
    }
    call.reply(m_gate.cancel(call.message().sender(), token));
}

void InstallerService::install(dbus::MethodCall& call)
{
    m_idleTimer.start();

    dbus::VariantMap map;
    std::string token;
    // As in GetLayout: an undecodable body is answered as a bad call, not as
    // bad options, because the two say different things about what happened.
    if (!call.read(map, token)) {
        CF_WARNING(kLog) << "cutefish-installer: Install call could not be read as \"a{sv}s\""
                         << " from" << call.message().sender();
        call.replyError(kErrorBadCall, kMessageBadCall);
        return;
    }
    const std::optional<installer::Options> options = installer::optionsFromMap(map);
    if (!options) {
        call.replyError("org.freedesktop.DBus.Error.InvalidArgs", "Incomplete options");
        return;
    }
    if (m_running || m_authorizing) {
        call.replyError(kErrorBusy, "An installation is running");
        return;
    }
    installer::PartitionPlan plan;
    if (const std::string problem = checkOptions(*options, &plan); !problem.empty()) {
        call.replyError("org.freedesktop.DBus.Error.InvalidArgs", problem);
        return;
    }

    // The confirmation is spent here, before polkit is asked, so a call that was
    // never confirmed cannot even trigger an authentication dialog. What the
    // caller accepted is the plan that is about to run; the disk is read again
    // in start(), and a table that moved in the meantime stops the installation.
    const installer::Destruction destruction = destructionOf(*options, plan);
    if (destruction.destroysData()
        && !m_gate.accept(call.message().sender(), token, destruction.fingerprint())) {
        CF_WARNING(kLog) << "cutefish-installer: Install refused without a confirmation for" << destruction.disk
                         << "from" << call.message().sender();
        call.replyError(kErrorNotConfirmed, kMessageNotConfirmed);
        return;
    }

    dbus::Message check = m_bus->newMethodCall("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
                                               "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization");
    const PolkitSubject subject {"system-bus-name", {{"name", dbus::Variant(call.message().sender())}}};
    // Which kind of machine this is, said by the service rather than by the
    // caller: details belong to whoever asks polkit, and the one asking is this
    // process. A machine running the system off live media has no administrator
    // password to type, so the shipped rule lets an active local session through
    // there and nowhere else; off a live medium the policy's auth_admin_keep
    // stands and an installed disk costs a password.
    std::map<std::string, std::string> details;
    if (std::filesystem::exists(m_settings.paths.squashfs))
        details["mori.context"] = "live-medium";
    // CheckAuthorization takes (sa{sv}) s a{ss} u s, the last being polkit's
    // own cancellation id - a string, not an object path, as its introspection
    // says - and 1 means the caller may be asked, where the policy wants a
    // password.
    check.append(subject, std::string(kAction), details, uint32_t(1), std::string());

    m_authorizing = true;
    dbus::MethodCall request = call;
    const std::string confirmed = destruction.fingerprint();
    m_authorization = m_bus->callAsync(
            check,
            [this, request, options = *options, confirmed](const dbus::Reply& reply) mutable {
                m_authorizing = false;
                m_idleTimer.start();

                // polkit answers CheckAuthorization with one struct, not with
                // three arguments: its own introspection data, read out of the
                // polkitd binary, declares
                //   <arg type='(bba{ss})' name='result' direction='out'/>
                // so the tuple is the shape the answer really arrives in and the
                // read says whether it arrived that way at all. An answer that
                // does not decode is logged with the name that came back and
                // leaves the installation unauthorized; nothing here treats a
                // failed read as agreement.
                std::tuple<bool, bool, std::map<std::string, std::string>> result {
                        false, false, std::map<std::string, std::string> {}};
                if (!reply.read(result))
                    CF_WARNING(kLog) << "cutefish-installer: cannot read the polkit answer:"
                                     << reply.error().name << ' ' << reply.error().message;
                else if (std::get<1>(result))
                    CF_INFO(kLog) << "cutefish-installer: polkit granted the installation without asking anyone";
                const bool authorized = std::get<0>(result);

                if (!authorized) {
                    request.replyError(kErrorDenied, "Not authorized to install");
                    return;
                }
                request.reply();
                start(options, confirmed);
            },
            std::chrono::minutes(5));
}

std::string InstallerService::checkOptions(const installer::Options& options, installer::PartitionPlan* planned) const
{
    const std::vector<Disk> disks = this->disks();
    const auto disk = std::find_if(disks.begin(), disks.end(),
                                   [&options](const Disk& disk) { return disk.path == options.disk; });
    if (disk == disks.end())
        return "Not a disk the system can be installed on: " + options.disk;
    const bool erase = options.partitioning.empty();
    if (erase && disk->size < installer::kMinimumDiskSize && m_settings.testDisks.empty())
        return "The disk is too small";
    std::optional<installer::DiskLayout> layout = layoutOf(options.disk);
    if (!layout)
        return "The disk cannot be read: " + options.disk;
    const bool encrypted = !options.encryptionPassword.empty();
    if (encrypted && !erase)
        return "Only an erased disk can be encrypted";
    if (encrypted && !installer::isValidEncryptionPassword(options.encryptionPassword))
        return "Not a password that can encrypt the disk";
    const bool uefi = std::filesystem::exists("/sys/firmware/efi");
    std::optional<installer::PartitionPlan> plan = erase
            ? installer::PartitionPlan::eraseDisk(std::move(*layout), uefi, encrypted)
            : installer::PartitionPlan::fromMap(options.partitioning, std::move(*layout));
    if (!plan)
        return "The partitions on the disk changed; look at them again";
    if (const std::string problem = plan->problem(uefi); !problem.empty())
        return problem;
    if (planned)
        *planned = std::move(*plan);
    if (!installer::isValidUserName(options.userName) || isSystemAccount(options.userName))
        return "Not a user name that can be used: " + options.userName;
    if (options.password.empty() || options.password.find_first_of(":\n") != std::string::npos)
        return "Not a password that can be set";
    if (!strings::isValidUtf8(options.fullName))
        return "Not a valid full name";
    if (!installer::isValidHostName(options.hostName))
        return "Not a valid computer name: " + options.hostName;
    if (!installer::isValidTimeZone(options.timeZone))
        return "Not a time zone: " + options.timeZone;
    if (!options.language.empty() && !installer::isValidLocale(options.language))
        return "Not a locale the system can use: " + options.language;
    if (!options.picture.empty() && !installer::isValidPictureName(options.picture))
        return "Not an account picture: " + options.picture;
    if (!options.keyboardLayout.empty() && !installer::isValidKeyboardLayout(options.keyboardLayout))
        return "Not a keyboard layout: " + options.keyboardLayout;
    return {};
}

void InstallerService::start(const installer::Options& options, const std::string& confirmed)
{
    // Again now that it is authorized: the disk may have changed meanwhile.
    installer::PartitionPlan plan;
    if (const std::string problem = checkOptions(options, &plan); !problem.empty()) {
        m_object->emitSignal("Finished", false, problem);
        return;
    }
    // And again as what was promised. The confirmation was given for one disk of
    // one size with one set of partitions on it; if any of that has moved, what
    // would be erased now is not what anyone agreed to, and the installation
    // stops there instead of running a plan nobody confirmed.
    const installer::Destruction now = destructionOf(options, plan);
    if (now.destroysData() && now.fingerprint() != confirmed) {
        CF_WARNING(kLog) << "cutefish-installer: the disk changed after it was confirmed; not installing";
        m_object->emitSignal("Finished", false,
                             "The disk is not what it was when it was confirmed; look at it again.");
        return;
    }
    m_running = true;
    m_keepAwake->hold();
    m_object->emitPropertiesChanged({"Running"});
    if (m_thread.joinable())
        m_thread.join();

    const cutefish::base::LoopHandle loop = cutefish::base::EventLoop::current()->handle();
    if (m_settings.runJob) {
        // A test's own job, so the gates can be proved without a disk to destroy.
        m_thread = std::thread([this, loop, options, plan = std::move(plan), run = m_settings.runJob] {
            const std::string error = run(options, plan);
            loop.post([this, error] { finished(error); });
        });
        return;
    }
    m_thread = std::thread([this, loop, paths = m_settings.paths, options, plan = std::move(plan)] {
        InstallJob job(paths, options, plan);
        job.onProgress = [this, loop](const std::string& stage, double fraction) {
            loop.post([this, stage, fraction] { m_object->emitSignal("Progress", stage, fraction); });
        };
        const std::string error = job.run();
        loop.post([this, error] { finished(error); });
    });
}

void InstallerService::finished(const std::string& error)
{
    if (m_thread.joinable())
        m_thread.join();
    m_running = false;
    m_keepAwake->release();
    if (!error.empty())
        CF_WARNING(kLog) << "cutefish-installer: installation failed:" << error;
    m_object->emitPropertiesChanged({"Running"});
    m_object->emitSignal("Finished", error.empty(), error);
    m_idleTimer.start();
}

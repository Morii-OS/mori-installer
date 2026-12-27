// SPDX-FileCopyrightText: 2026 Mori OS Contributors
// SPDX-License-Identifier: BSD-3-Clause

// The gates on org.cutefish.Installer's Install, driven over a bus the way the
// installer window drives them. Every case here is a way a disk could be erased
// that nobody would have agreed to, which is why they are on the bus and not on
// the class: the service is the thing that has to refuse.

#include "authorization.h"
#include "installerservice.h"

#include "common/installer.h"
#include "common/partitioning.h"

#include "base/dbus.h"
#include "base/event_loop.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace base = cutefish::base;
namespace dbus = cutefish::base::dbus;

namespace {

constexpr uint64_t kGB = 1000ULL * 1000ULL * 1000ULL;

// Synthetic names. Neither is a disk this machine runs on, and the test's own
// runJob is what stands in for the installer, so nothing can be written to
// anything by these tests.
const std::string kTarget = "/dev/mori-test-target";
const std::string kOther = "/dev/mori-test-other";

bool runUntil(base::EventLoop& loop, const std::function<bool()>& done, int seconds = 10)
{
    if (done())
        return true;
    const int check = loop.startTimer(std::chrono::milliseconds(5), true, [&] {
        if (done())
            loop.quit();
    });
    const int timeout = loop.startTimer(std::chrono::seconds(seconds), false, [&] { loop.quit(); });
    loop.run();
    loop.stopTimer(check);
    loop.stopTimer(timeout);
    return done();
}

// An authority that answers what it is told and says what it was asked, so a
// test can show polkit is consulted for the action the policy declares, and
// that a denial stops the installation.
//
// The two signatures are polkit's own, read from the introspection data inside
// the polkitd binary of the same Debian release this builds against:
//   <arg type='(sa{sv})' name='subject' direction='in'/>
//   <arg type='s' name='action_id' direction='in'/>
//   <arg type='a{ss}' name='details' direction='in'/>
//   <arg type='u' name='flags' direction='in'/>
//   <arg type='s' name='cancellation_id' direction='in'/>
//   <arg type='(bba{ss})' name='result' direction='out'/>
// The answer is one struct, which is why the service reads it as a tuple.
// `flat` is the negative control: an authority that answers in the shape the
// method does not have, to show the service fails closed on it.
class FakePolkit
{
public:
    explicit FakePolkit(base::EventLoop* loop, bool flat = false)
        : m_bus(dbus::Connection::open(dbus::Connection::Bus::Session, loop))
    {
        if (!m_bus)
            return;
        m_object = std::make_unique<dbus::Object>(m_bus.get(), "/org/freedesktop/PolicyKit1/Authority",
                                                 "org.freedesktop.PolicyKit1.Authority");
        m_object->addMethod(
                "CheckAuthorization", "(sa{sv})sa{ss}us", flat ? "bba{ss}" : "(bba{ss})",
                [this, flat](dbus::MethodCall& call) {
                    ++checks;
                    lastAction = call.message().argument<std::string>(1).value_or("");
                    lastDetails = call.message()
                                          .argument<std::map<std::string, std::string>>(2)
                                          .value_or(std::map<std::string, std::string> {});
                    const std::map<std::string, std::string> none;
                    if (flat) {
                        call.reply(authorize, false, none);
                        return;
                    }
                    // polkit's own answer to a session it will not authorise is
                    // (false, false, {}), not an error.
                    call.reply(std::make_tuple(authorize, false, none));
                },
                {{"subject", "action_id", "details", "flags", "cancellation_id"}, {"result"}});
        m_valid = m_object->publish() && m_bus->requestName("org.freedesktop.PolicyKit1");
    }

    ~FakePolkit()
    {
        if (m_bus)
            m_bus->releaseName("org.freedesktop.PolicyKit1");
    }

    bool hasBus() const { return m_bus != nullptr; }
    bool isValid() const { return m_valid; }
    void reset()
    {
        checks = 0;
        lastAction.clear();
        lastDetails.clear();
    }

    bool authorize = true;
    int checks = 0;
    std::string lastAction;
    std::map<std::string, std::string> lastDetails;

private:
    std::unique_ptr<dbus::Connection> m_bus;
    std::unique_ptr<dbus::Object> m_object;
    bool m_valid = false;
};

// A disk with a GPT table, an EFI partition, 40 GB of data and `extra` more
// partitions of it. Erasing it destroys all of that, which is the point.
installer::DiskLayout layoutWith(const std::string& disk, int extra)
{
    installer::DiskLayout layout;
    layout.disk = disk;
    layout.size = 100 * kGB;
    layout.sectorSize = 512;
    layout.table = "gpt";
    layout.partitions = {
            {1, disk + std::string("1"), installer::kMiB, 512 * installer::kMiB,
             "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "vfat", "EFI"},
            {2, disk + std::string("2"), 513 * installer::kMiB, 40 * kGB,
             "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "ntfs", "Data"},
    };
    for (int i = 0; i < extra; ++i) {
        const int number = int(layout.partitions.size()) + 1;
        layout.partitions.push_back({number,
                                     disk + std::to_string(number),
                                     41 * kGB + uint64_t(i) * kGB,
                                     kGB,
                                     "0fc63daf-8483-4772-8e79-3d69d8477de4",
                                     "ext4",
                                     "Old"});
    }
    return layout;
}

installer::Options validOptions(const std::string& disk)
{
    installer::Options options;
    options.disk = disk;
    options.fullName = "Test Person";
    options.userName = "moritester";
    // Nothing here is a secret and the value says so: scripts/check-credentials.sh in
    // mori-os reports a quoted assignment that reads like a credential, and a test suite
    // that its own project cannot run clean is a suite that gets skipped.
    options.password = "example-password";
    options.hostName = "mori-test";
    options.timeZone = "America/New_York";
    return options;
}

// A plan that uses the existing EFI partition and puts the system in the free
// space after the data: no new table, nothing deleted, nothing formatted.
dbus::VariantMap planInFreeSpace(const installer::DiskLayout& layout)
{
    installer::PartitionPlan plan(layout);
    if (!plan.assign(0, "/boot/efi", false, {}))
        return {};
    const std::vector<installer::PartitionPlan::Region> free = plan.freeRegions();
    if (free.empty())
        return {};
    // A BIOS boot partition on a GPT disk, which is what a machine that is not
    // booted by UEFI needs; harmless where it is not, and the plan has to be
    // valid either way for this test to mean anything.
    if (!plan.add(free.back().start, installer::kMiB, installer::kMountBiosBoot, {}))
        return {};
    const installer::PartitionPlan::Region rest = plan.freeRegions().back();
    if (!plan.add(rest.start, rest.size, "/", "ext4"))
        return {};
    return plan.toMap();
}

struct CallState
{
    bool done = false;
    dbus::Reply reply;
};

} // namespace

class InstallGate : public ::testing::Test
{
protected:
    // Whether this machine is running the system off live media, which the
    // service decides by finding the live file system where it expects it.
    virtual bool liveMedium() const { return false; }
    // Whether the authority answers CheckAuthorization the way polkit does. A
    // test turns this off to see what the service makes of an answer that does
    // not have the shape the method's reply has.
    virtual bool shapedAuthority() const { return true; }

    void SetUp() override
    {
        m_polkit = std::make_unique<FakePolkit>(&m_loop, /*flat=*/!shapedAuthority());
        if (!m_polkit->hasBus())
            return;

        m_settings.testDisks = {kTarget, kOther};
        if (liveMedium()) {
            m_liveFile = std::filesystem::temp_directory_path() / "mori-gate-test-filesystem.squashfs";
            std::ofstream(m_liveFile) << "stands in for the live system's file system";
            m_settings.paths.squashfs = m_liveFile.string();
        } else {
            m_settings.paths.squashfs = "/proc/mori-gate-test-no-live-medium";
        }
        m_settings.readLayout = [this](const std::string& disk) { return layoutFor(disk); };
        m_settings.runJob = [this](const installer::Options& options, const installer::PartitionPlan&) {
            ++m_runs;
            std::lock_guard<std::mutex> guard(m_guard);
            m_runDisks.push_back(options.disk);
            return std::string();
        };

        m_bus = dbus::Connection::open(dbus::Connection::Bus::Session, &m_loop);
        m_client = dbus::Connection::open(dbus::Connection::Bus::Session, &m_loop);
        m_other = dbus::Connection::open(dbus::Connection::Bus::Session, &m_loop);
        if (!m_bus || !m_client || !m_other || !m_polkit->isValid())
            return;
        m_service = std::make_unique<InstallerService>(m_settings);
        if (!m_bus->requestName(installer::kService) || !m_service->exportTo(m_bus.get()))
            return;

        dbus::MatchRule rule;
        rule.path = installer::kPath;
        rule.interface = installer::kInterface;
        rule.member = "Finished";
        m_finished = m_client->subscribe(rule, [this](const dbus::Message& signal) {
            bool ok = false;
            std::string error;
            if (signal.read(ok, error))
                m_finishes.push_back({ok, error});
            else
                m_finishes.push_back({false, "<a Finished signal that could not be read>"});
        });
        m_ready = true;
    }

    void TearDown() override
    {
        m_finished.reset();
        m_service.reset();
        if (m_bus)
            m_bus->releaseName(installer::kService);
        m_other.reset();
        m_client.reset();
        m_bus.reset();
        m_polkit.reset();
        if (!m_liveFile.empty())
            std::filesystem::remove(m_liveFile);
    }

    // The disk as the service sees it. `m_moveAfterRead` makes the table change
    // at a chosen read, so the gap between being confirmed and being started can
    // be opened on purpose.
    std::optional<installer::DiskLayout> layoutFor(const std::string& disk)
    {
        int extra = 0;
        if (disk == kTarget) {
            std::lock_guard<std::mutex> guard(m_guard);
            ++m_reads;
            extra = (m_moveAfterRead && m_reads >= m_moveAfterRead) ? m_movedExtra : m_targetExtra;
        }
        return layoutWith(disk, extra);
    }
    void moveTheDiskAfter(int read, int extra)
    {
        std::lock_guard<std::mutex> guard(m_guard);
        m_moveAfterRead = read;
        m_movedExtra = extra;
    }
    int reads()
    {
        std::lock_guard<std::mutex> guard(m_guard);
        return m_reads;
    }

    struct Result
    {
        std::shared_ptr<CallState> state;
        dbus::PendingCall pending;

        bool done() const { return state && state->done; }
        const dbus::Reply& reply() const { return state->reply; }
        const dbus::Error& error() const { return state->reply.error(); }
    };

    dbus::Message newCall(dbus::Connection& from, const std::string& method)
    {
        return from.newMethodCall(installer::kService, installer::kPath, installer::kInterface, method);
    }

    // Calls and waits. The service answers on the loop this test runs, so a
    // blocking call here would wait for a dispatch that cannot happen.
    Result send(dbus::Connection& from, dbus::Message& message)
    {
        Result result;
        result.state = std::make_shared<CallState>();
        const std::shared_ptr<CallState> state = result.state;
        result.pending = from.callAsync(message, [state](const dbus::Reply& reply) {
            state->done = true;
            state->reply = reply;
        });
        runUntil(m_loop, [state] { return state->done; });
        return result;
    }

    Result confirm(const installer::Options& options, bool acknowledged)
    {
        dbus::Message message = newCall(*m_client, "ConfirmErase");
        message.append(installer::toMap(options), acknowledged);
        return send(*m_client, message);
    }
    // Asks, and takes the answers the method gives: the confirmation, the words
    // it was given for, and whether anything is destroyed at all.
    Result confirmErase(const installer::Options& options, std::string* token, std::string* warning,
                        bool* erases = nullptr, bool acknowledged = true)
    {
        Result result = confirm(options, acknowledged);
        bool destroys = false;
        if (!result.error().isSet() && result.reply().read(*token, *warning, destroys)) {
            if (erases)
                *erases = destroys;
            return result;
        }
        *token = std::string();
        *warning = std::string();
        if (erases)
            *erases = false;
        return result;
    }
    Result install(const installer::Options& options, const std::string& token, dbus::Connection* from = nullptr)
    {
        dbus::Connection& caller = from ? *from : *m_client;
        dbus::Message message = newCall(caller, "Install");
        message.append(installer::toMap(options), token);
        return send(caller, message);
    }
    Result cancel(const std::string& token)
    {
        dbus::Message message = newCall(*m_client, "CancelConfirmation");
        message.append(token);
        return send(*m_client, message);
    }
    Result getLayout(const dbus::Variant& disk)
    {
        dbus::Message message = newCall(*m_client, "GetLayout");
        message.appendAs(disk);
        return send(*m_client, message);
    }
    // Waits for the installation to say it is done, which it does after the job
    // thread has run.
    bool waitFinished(size_t atLeast = 1)
    {
        return runUntil(m_loop, [this, atLeast] { return m_finishes.size() >= atLeast; });
    }

    // The two things a destructive plan has to give the caller: words, and a
    // token that is not empty.
    std::string confirmedToken(const installer::Options& options, std::string* warning = nullptr)
    {
        std::string token;
        std::string words;
        const Result result = confirmErase(options, &token, &words);
        EXPECT_FALSE(result.error().isSet()) << result.error().name << ": " << result.error().message;
        if (warning)
            *warning = words;
        return token;
    }

    std::unique_ptr<FakePolkit> m_polkit;
    std::unique_ptr<dbus::Connection> m_bus;
    std::unique_ptr<dbus::Connection> m_client;
    std::unique_ptr<dbus::Connection> m_other;
    std::unique_ptr<InstallerService> m_service;
    InstallerService::Settings m_settings;
    base::EventLoop m_loop;
    dbus::Match m_finished;
    bool m_ready = false;
    std::filesystem::path m_liveFile;

    std::mutex m_guard;
    std::vector<std::string> m_runDisks;
    std::atomic<int> m_runs {0};
    int m_targetExtra = 0;
    int m_moveAfterRead = 0;
    int m_movedExtra = 0;
    int m_reads = 0;
    std::vector<std::pair<bool, std::string>> m_finishes;
};

class InstallGateOnLiveMedium : public InstallGate
{
protected:
    bool liveMedium() const override { return true; }
};

class InstallGateOnUnshapedAuthority : public InstallGate
{
protected:
    bool shapedAuthority() const override { return false; }
};

// ---------------------------------------------------------------- authorised

TEST_F(InstallGate, aConfirmedPlanRunsAndRunsOnce)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    std::string warning;
    const std::string token = confirmedToken(options, &warning);
    // The words a person has to have read: which disk, that it is erased, that
    // it cannot be undone.
    ASSERT_FALSE(warning.empty());
    EXPECT_NE(warning.find(kTarget), std::string::npos);
    EXPECT_NE(warning.find("erased"), std::string::npos);
    EXPECT_NE(warning.find("cannot be undone"), std::string::npos);
    ASSERT_FALSE(token.empty());
    EXPECT_EQ(m_polkit->checks, 0) << "being shown the warning must not already ask polkit";

    m_polkit->reset();
    const Result started = install(options, token);
    ASSERT_FALSE(started.error().isSet()) << started.error().name << ": " << started.error().message;
    EXPECT_EQ(m_polkit->lastAction, installer::kInstallAction);
    ASSERT_TRUE(waitFinished());
    ASSERT_EQ(m_finishes.size(), 1u);
    EXPECT_TRUE(m_finishes.front().first) << m_finishes.front().second;
    EXPECT_EQ(m_runs.load(), 1);
    std::vector<std::string> disks;
    {
        std::lock_guard<std::mutex> guard(m_guard);
        disks = m_runDisks;
    }
    ASSERT_EQ(disks.size(), 1u);
    EXPECT_EQ(disks.front(), kTarget);
}

TEST_F(InstallGate, polkitIsAskedForTheActionThePolicyDeclares)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    const Result started = install(options, token);
    ASSERT_FALSE(started.error().isSet()) << started.error().name << ": " << started.error().message;
    EXPECT_EQ(m_polkit->checks, 1);
    EXPECT_EQ(m_polkit->lastAction, installer::kInstallAction);
    // Nothing here is a live medium, so the service tells polkit nothing that
    // the shipped rule would wave through, and the policy's own default stands.
    EXPECT_EQ(m_polkit->lastDetails.count("mori.context"), 0u);
}

TEST_F(InstallGateOnLiveMedium, onlyTheServiceCanSayThisIsALiveMedium)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    const Result started = install(options, token);
    ASSERT_FALSE(started.error().isSet()) << started.error().name << ": " << started.error().message;
    // The detail the rule reads is set from the service's own path, so a caller
    // cannot name itself a live medium to escape being asked.
    ASSERT_EQ(m_polkit->lastDetails.count("mori.context"), 1u);
    EXPECT_EQ(m_polkit->lastDetails.at("mori.context"), "live-medium");
}

// -------------------------------------------------------------- unauthorised

TEST_F(InstallGate, nothingIsErasedWithoutAConfirmation)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    m_polkit->reset();
    // The call as it was before: options alone, and that was enough to wipe a
    // disk.
    const Result refused = install(options, "");
    ASSERT_TRUE(refused.error().isSet());
    EXPECT_EQ(refused.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(refused.error().message, installer::kMessageNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
    EXPECT_EQ(m_polkit->checks, 0) << "an unconfirmed call must not even raise a dialog";
    EXPECT_TRUE(m_finishes.empty());
}

TEST_F(InstallGate, aConfirmationIsNotGivenToACallerThatHasNotBeenTold)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    // Asking what would happen is not agreeing to it. The words come back - this
    // is the end that reads the disk, so this is the end that has to say what is
    // lost - but the confirmation does not, and the empty one that is answered
    // instead of a token is worth nothing at the gate.
    std::string token;
    std::string warning;
    bool erases = false;
    const Result notTold = confirmErase(options, &token, &warning, &erases, false);
    ASSERT_FALSE(notTold.error().isSet()) << notTold.error().name << ": " << notTold.error().message;
    EXPECT_TRUE(token.empty()) << "an unacknowledged call was handed a confirmation";
    EXPECT_NE(warning.find("Everything on"), std::string::npos) << warning;
    EXPECT_TRUE(erases) << "the service did not say the disk is erased, so the page cannot either";
    EXPECT_EQ(m_runs.load(), 0);
    EXPECT_EQ(m_polkit->checks, 0) << "asking what would be lost raised an authorization dialog";

    const Result refused = install(options, token);
    ASSERT_TRUE(refused.error().isSet()) << "the answer to a question was accepted as an erasure order";
    EXPECT_EQ(refused.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
    EXPECT_TRUE(m_finishes.empty());
}

TEST_F(InstallGate, aTokenCannotBeGuessedIntoExistence)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    for (const char* guess : {"", "mori-00000000000000000000000000000000", "mori-deadbeef", "yes"}) {
        const Result refused = install(options, guess);
        ASSERT_TRUE(refused.error().isSet()) << guess;
        EXPECT_EQ(refused.error().name, installer::kErrorNotConfirmed) << guess;
    }
    EXPECT_EQ(m_runs.load(), 0);
    // A refused guess leaves a real confirmation alone, so guessing cannot spend
    // the confirmation the caller does have.
    const std::string token = confirmedToken(options);
    ASSERT_TRUE(install(options, "mori-00000000000000000000000000000000").error().isSet());
    EXPECT_FALSE(install(options, token).error().isSet());
    EXPECT_TRUE(waitFinished());
    EXPECT_EQ(m_runs.load(), 1);
}

TEST_F(InstallGate, aConfirmationIsWorthNothingToAnotherConnection)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    // Some other client in the session - another application, or a process that
    // saw the token - cannot spend it.
    const Result stolen = install(options, token, m_other.get());
    ASSERT_TRUE(stolen.error().isSet());
    EXPECT_EQ(stolen.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
    // And it is still good for the connection that was shown the warning.
    EXPECT_FALSE(install(options, token).error().isSet());
    EXPECT_TRUE(waitFinished());
    EXPECT_EQ(m_runs.load(), 1);
}

TEST_F(InstallGate, aConfirmationIsWorthNothingForAnotherDisk)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const std::string token = confirmedToken(validOptions(kTarget));
    const Result wrongDisk = install(validOptions(kOther), token);
    ASSERT_TRUE(wrongDisk.error().isSet());
    EXPECT_EQ(wrongDisk.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
    // The other disk gets a confirmation of its own, which does not authorise
    // the first one.
    const std::string forOther = confirmedToken(validOptions(kOther));
    EXPECT_NE(forOther, token);
    EXPECT_TRUE(install(validOptions(kTarget), forOther).error().isSet());
    EXPECT_EQ(m_runs.load(), 0);
}

TEST_F(InstallGate, aDenialFromPolkitStopsTheInstallation)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    m_polkit->authorize = false;
    const Result refused = install(options, token);
    ASSERT_TRUE(refused.error().isSet());
    EXPECT_EQ(refused.error().name, installer::kErrorDenied);
    EXPECT_EQ(m_runs.load(), 0);
    EXPECT_TRUE(m_finishes.empty());
    // The confirmation went with the attempt. A denial is not a reason to let
    // the same token be retried until polkit changes its mind; someone who still
    // means it is told again, in words, what the disk will cost.
    m_polkit->authorize = true;
    EXPECT_EQ(install(options, token).error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
}

TEST_F(InstallGate, aDiskThatIsNotOnTheSystemIsRefused)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions("/dev/mori-not-a-disk");
    const Result refused = confirm(options, true);
    ASSERT_TRUE(refused.error().isSet());
    EXPECT_NE(refused.error().message.find("Not a disk"), std::string::npos) << refused.error().message;
    ASSERT_TRUE(install(options, "mori-00000000000000000000000000000000").error().isSet());
    EXPECT_EQ(m_runs.load(), 0);
}

TEST_F(InstallGateOnUnshapedAuthority, anAuthorityThatDoesNotAnswerInTheShapeStopsTheInstallation)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // CheckAuthorization answers with one struct, (bba{ss}); an authority that
    // replies with three arguments instead is not answering this method. The
    // read has to say so and the installation has to stop - a service that read
    // the tuple, failed, and carried on would have erased the disk on the
    // strength of an answer it never got.
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    const Result refused = install(options, token);
    ASSERT_TRUE(refused.error().isSet()) << "the installation went ahead on an unreadable answer";
    EXPECT_EQ(refused.error().name, installer::kErrorDenied);
    EXPECT_EQ(m_polkit->checks, 1);
    EXPECT_EQ(m_runs.load(), 0);
    EXPECT_TRUE(m_finishes.empty());
}

// ----------------------------------------------------------------- cancelled

TEST_F(InstallGate, aCancelledConfirmationIsWorthNothing)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);

    const Result cancelled = cancel(token);
    ASSERT_FALSE(cancelled.error().isSet()) << cancelled.error().message;
    bool did = false;
    ASSERT_TRUE(cancelled.reply().read(did));
    EXPECT_TRUE(did);

    const Result refused = install(options, token);
    ASSERT_TRUE(refused.error().isSet());
    EXPECT_EQ(refused.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
    // Taking it back twice is not an error, but the second time says so.
    const Result again = cancel(token);
    ASSERT_FALSE(again.error().isSet());
    bool second = true;
    ASSERT_TRUE(again.reply().read(second));
    EXPECT_FALSE(second);
}

TEST_F(InstallGate, aTokenIsSpentByTheInstallationItWasGivenFor)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    ASSERT_FALSE(install(options, token).error().isSet());
    ASSERT_TRUE(waitFinished());
    EXPECT_EQ(m_runs.load(), 1);

    // The same disk again, one moment later: it has to be confirmed again,
    // because the person has to be told again.
    const Result replay = install(options, token);
    ASSERT_TRUE(replay.error().isSet());
    EXPECT_EQ(replay.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 1) << "the second Install wrote to the disk";
    EXPECT_EQ(m_finishes.size(), 1u);
}

// ------------------------------------------------ a partition table that moved

TEST_F(InstallGate, aDiskThatChangedAfterItWasConfirmedIsNotWrittenTo)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    EXPECT_EQ(reads(), 1) << "ConfirmErase is expected to read the disk once";
    // Partitions appear on the disk after the caller was told what was there and
    // before the installation looks again: what would be destroyed now is not
    // what anyone agreed to. The third read is the one in start(), after
    // polkit - the second, in Install, still sees what was confirmed.
    moveTheDiskAfter(3, 2);
    const Result accepted = install(options, token);
    // polkit was satisfied and the call was answered, and then the installation
    // stopped itself before anything ran.
    ASSERT_FALSE(accepted.error().isSet()) << accepted.error().name << ": " << accepted.error().message;
    EXPECT_EQ(reads(), 3);
    ASSERT_TRUE(waitFinished());
    ASSERT_EQ(m_finishes.size(), 1u);
    EXPECT_FALSE(m_finishes.front().first);
    EXPECT_NE(m_finishes.front().second.find("not what it was"), std::string::npos)
            << m_finishes.front().second;
    EXPECT_EQ(m_runs.load(), 0);
}

TEST_F(InstallGate, aDiskThatChangedBeforeItWasInstalledIsCaughtAtTheGate)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    const installer::Options options = validOptions(kTarget);
    const std::string token = confirmedToken(options);
    // The change happens while the caller sits on the answer: the token is bound
    // to the plan it was given for, so the installation does not even reach
    // polkit.
    moveTheDiskAfter(2, 2);
    const Result refused = install(options, token);
    ASSERT_TRUE(refused.error().isSet());
    EXPECT_EQ(refused.error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_polkit->checks, 0);
    EXPECT_EQ(m_runs.load(), 0);
}

// ------------------------------------------------- bodies that do not decode

// What a call whose body never decoded has to produce: an error saying the call
// was not in the form the service takes, and nothing else happening. Where that
// answer comes from is recorded rather than assumed - see the ReadShape tests
// below and the note in the PR: D-Bus itself checks a body against the
// signature the method declares before the service is reached, and the service
// checks the read again.
void expectRefusedAsAFormProblem(const char* key, const dbus::Error& error)
{
    EXPECT_EQ(error.name, installer::kErrorBadCall) << key;
    EXPECT_EQ(error.message.find("Incomplete options"), std::string::npos)
            << key << ": blamed the options for a body that never decoded";
    EXPECT_EQ(error.message.find("Not a disk"), std::string::npos)
            << key << ": blamed the disk for a body that never decoded";
    EXPECT_EQ(error.message.find("confirm"), std::string::npos)
            << key << ": blamed the confirmation for a body that never decoded";
    ::testing::Test::RecordProperty(key, error.name + " / " + error.message);
}

TEST_F(InstallGate, aCallThatDoesNotDecodeIsNotReportedAsBadOptions)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // S-3. Install takes "a{sv}s", GetLayout "s", ConfirmErase "a{sv}b",
    // CancelConfirmation "s". None of them may answer a body it could not read
    // with a complaint about the caller's content, and none of them may reach
    // polkit or the disk on the way to saying so.
    {
        dbus::Message message = newCall(*m_client, "Install");
        message.append(int32_t(7));
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet()) << "the call was accepted";
        expectRefusedAsAFormProblem("install_int", refused.error());
        EXPECT_EQ(m_runs.load(), 0);
        EXPECT_EQ(m_polkit->checks, 0);
    }
    {
        // The map's shape is right and the token's is not: read the token as a
        // string anyway and the caller has an empty confirmation, which is what
        // the unchecked used to hand the gate.
        dbus::Message message = newCall(*m_client, "Install");
        message.append(installer::toMap(validOptions(kTarget)), int32_t(7));
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet()) << "the call was accepted";
        expectRefusedAsAFormProblem("install_map_int", refused.error());
        EXPECT_EQ(m_runs.load(), 0);
        EXPECT_EQ(m_polkit->checks, 0);
    }
    {
        dbus::Message message = newCall(*m_client, "Install");
        message.append(int32_t(7), std::string("mori-nothing"));
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet());
        expectRefusedAsAFormProblem("install_int_string", refused.error());
        EXPECT_EQ(m_runs.load(), 0);
    }
    {
        // GetLayout with no argument at all. Before the read was checked this
        // answered that the empty disk name is not a disk - the service blamed
        // the caller's content for a message that never decoded.
        dbus::Message message = newCall(*m_client, "GetLayout");
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet());
        expectRefusedAsAFormProblem("getlayout_empty", refused.error());
    }
    {
        const Result refused = getLayout(dbus::Variant(int32_t(7)));
        ASSERT_TRUE(refused.error().isSet()) << "GetLayout took an int where it reads a string";
        expectRefusedAsAFormProblem("getlayout_int", refused.error());
    }
    {
        dbus::Message message = newCall(*m_client, "GetLayout");
        message.append(std::string(kTarget), std::string("one argument too many"));
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet());
        expectRefusedAsAFormProblem("getlayout_extra", refused.error());
    }
    {
        dbus::Message message = newCall(*m_client, "CancelConfirmation");
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet());
        expectRefusedAsAFormProblem("cancel_empty", refused.error());
    }
    {
        dbus::Message message = newCall(*m_client, "ConfirmErase");
        const Result refused = send(*m_client, message);
        ASSERT_TRUE(refused.error().isSet());
        expectRefusedAsAFormProblem("confirmerase_empty", refused.error());
        EXPECT_EQ(m_runs.load(), 0);
    }
    {
        // A control that these are refusals of the form and not of everything:
        // the disk the caller did name is still answered properly, so a service
        // that answered nothing would not pass.
        const Result refused = getLayout(dbus::Variant(kOther));
        EXPECT_FALSE(refused.error().isSet()) << refused.error().name << ": " << refused.error().message;
        dbus::VariantMap layout;
        ASSERT_TRUE(refused.reply().read(layout));
        EXPECT_EQ(layout["disk"].get<std::string>().value_or(""), kOther);
    }
    EXPECT_TRUE(m_finishes.empty()) << "a call that was refused still started something";
}

TEST_F(InstallGate, anEmptyMapIsStillIncompleteOptions)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // The control for the case above: a body that does decode and does hold
    // nothing is still the problem with the options it always was. Were this to
    // stop saying so, the test above would be passed by a service that answers
    // nothing.
    dbus::Message message = newCall(*m_client, "Install");
    message.append(dbus::VariantMap {}, std::string("mori-nothing"));
    const Result refused = send(*m_client, message);
    ASSERT_TRUE(refused.error().isSet());
    EXPECT_EQ(refused.error().name, "org.freedesktop.DBus.Error.InvalidArgs");
    EXPECT_EQ(refused.error().message, "Incomplete options");
    EXPECT_EQ(m_runs.load(), 0);
}

// ------------------------------------------------------------ not destructive

TEST_F(InstallGate, anInstallThatDestroysNothingNeedsNoConfirmation)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    installer::Options options = validOptions(kTarget);
    options.partitioning = planInFreeSpace(layoutWith(kTarget, 0));
    ASSERT_FALSE(options.partitioning.empty()) << "the fixture could not build a plan in free space";

    std::string token;
    std::string warning;
    bool erases = true;
    const Result asked = confirmErase(options, &token, &warning, &erases);
    ASSERT_FALSE(asked.error().isSet()) << asked.error().name << ": " << asked.error().message;
    // The words are still read - they say nothing is lost - but there is no
    // confirmation to spend, because there is nothing to confirm, and the service
    // says so rather than leaving the page to guess from the wording.
    EXPECT_TRUE(token.empty());
    EXPECT_FALSE(erases);
    EXPECT_NE(warning.find("free space"), std::string::npos) << warning;

    const Result started = install(options, "");
    ASSERT_FALSE(started.error().isSet()) << started.error().name << ": " << started.error().message;
    ASSERT_TRUE(waitFinished());
    ASSERT_EQ(m_finishes.size(), 1u);
    EXPECT_TRUE(m_finishes.front().first) << m_finishes.front().second;
    EXPECT_EQ(m_runs.load(), 1);
}

TEST_F(InstallGate, anEncryptedEraseIsSaidInWordsBeforeItIsConfirmed)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    installer::Options options = validOptions(kTarget);
    options.encryptionPassword = "eight-plus";
    std::string warning;
    const std::string token = confirmedToken(options, &warning);
    EXPECT_NE(warning.find("encrypted"), std::string::npos) << warning;
    EXPECT_NE(warning.find("cannot be recovered"), std::string::npos) << warning;
    // The encryption is part of what was confirmed. The same disk unencrypted is
    // a different plan and does not come with this token.
    EXPECT_EQ(install(validOptions(kTarget), token).error().name, installer::kErrorNotConfirmed);
    EXPECT_EQ(m_runs.load(), 0);
    EXPECT_FALSE(install(options, token).error().isSet());
    EXPECT_TRUE(waitFinished());
    EXPECT_EQ(m_runs.load(), 1);
}

// ---------------------------------------------------------------- the API

TEST_F(InstallGate, theServiceAdvertisesTheConfirmationMethods)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // Introspection is what a caller reads. A method that is not in it is a
    // method the installer window cannot find, and an argument the description
    // does not name is one a caller has to guess at.
    dbus::Message message = m_client->newMethodCall(installer::kService, installer::kPath,
                                                   "org.freedesktop.DBus.Introspectable", "Introspect");
    const Result result = send(*m_client, message);
    ASSERT_FALSE(result.error().isSet()) << result.error().name << ": " << result.error().message;
    const std::string xml = result.reply().value<std::string>(0).value_or("");
    SCOPED_TRACE(xml);
    EXPECT_FALSE(xml.empty());
    for (const char* member : {"ConfirmErase", "CancelConfirmation", "Install", "GetLayout", "GetDisks"})
        EXPECT_NE(xml.find(std::string("<method name=\"") + member + "\">"), std::string::npos) << member;
    // The names the window and the harness pass by, and the types they have to
    // be encoded as: a{sv} options, b acknowledge, s confirm, s warning.
    for (const char* argument : {"options", "acknowledge", "confirm", "warning", "disk", "cancelled"})
        EXPECT_NE(xml.find(std::string("name=\"") + argument + "\""), std::string::npos) << argument;
    EXPECT_NE(xml.find("type=\"a{sv}\""), std::string::npos);
    EXPECT_NE(xml.find("type=\"b\""), std::string::npos);
}

// ------------------------------------------- the read the service has to believe
//
// The shipped methods declare exactly what they read - "a{sv}s", "s", "a{sv}b" -
// and D-Bus refuses a body that does not match before the service is reached,
// which the test above records. That is a second layer, not the first one: a
// service whose declaration is ever looser than what its handler reads is left
// with only the read's return value, and an unchecked read turns "there was
// nothing to read" into a value the caller never sent.
//
// ReadShape is that case on purpose. Two methods declare "v", which admits any
// value; one checks the read the way the service now does, the other does what
// installerservice.cpp did at the commit this finding was raised against. Two
// more repeat the pair against the tight "a{sv}" the shipped methods declare.

namespace {

constexpr const char* kReadService = "org.mori.test.ReadShape";
constexpr const char* kReadPath = "/org/mori/test/ReadShape";
constexpr const char* kReadInterface = "org.mori.test.ReadShape";

bool callAndWait(base::EventLoop& loop, dbus::Connection& from, dbus::Message& message, dbus::Reply& out)
{
    const auto state = std::make_shared<CallState>();
    const dbus::PendingCall pending = from.callAsync(message, [state](const dbus::Reply& reply) {
        state->done = true;
        state->reply = reply;
    });
    const bool answered = runUntil(loop, [state] { return state->done; });
    out = state->reply;
    return answered;
}

} // namespace

class ReadShape : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_bus = dbus::Connection::open(dbus::Connection::Bus::Session, &m_loop);
        m_client = dbus::Connection::open(dbus::Connection::Bus::Session, &m_loop);
        if (!m_bus || !m_client)
            return;
        m_object = std::make_unique<dbus::Object>(m_bus.get(), kReadPath, kReadInterface);
        // What the service does now.
        m_object->addMethod(
                "Checked", "v", "a{sv}",
                [](dbus::MethodCall& call) {
                    dbus::VariantMap map;
                    if (!call.read(map)) {
                        call.replyError(installer::kErrorBadCall, installer::kMessageBadCall);
                        return;
                    }
                    call.reply(map);
                },
                {{"value"}, {"map"}});
        // What installerservice.cpp did at mori-installer@3acccf3.
        m_object->addMethod(
                "Discarded", "v", "a{sv}",
                [](dbus::MethodCall& call) {
                    dbus::VariantMap map;
                    call.read(map);
                    call.reply(map);
                },
                {{"value"}, {"map"}});
        // The same two readings against the declaration the shipped methods
        // actually carry, "a{sv}". These exist so that the "the checked read
        // refuses" results above cannot be produced by a service that refuses
        // everything: a well-formed call has to be read by both.
        m_object->addMethod(
                "CheckedTyped", "a{sv}", "a{sv}",
                [](dbus::MethodCall& call) {
                    dbus::VariantMap map;
                    if (!call.read(map)) {
                        call.replyError(installer::kErrorBadCall, installer::kMessageBadCall);
                        return;
                    }
                    call.reply(map);
                },
                {{"options"}, {"map"}});
        m_object->addMethod(
                "DiscardedTyped", "a{sv}", "a{sv}",
                [](dbus::MethodCall& call) {
                    dbus::VariantMap map;
                    call.read(map);
                    call.reply(map);
                },
                {{"options"}, {"map"}});
        m_ready = m_object->publish() && m_bus->requestName(kReadService);
    }

    void TearDown() override
    {
        if (m_bus)
            m_bus->releaseName(kReadService);
        m_object.reset();
        m_client.reset();
        m_bus.reset();
    }

    dbus::Reply call(const char* method, const dbus::Variant& value)
    {
        dbus::Message message = m_client->newMethodCall(kReadService, kReadPath, kReadInterface, method);
        message.append(value);
        dbus::Reply reply;
        EXPECT_TRUE(callAndWait(m_loop, *m_client, message, reply)) << method << " was never answered";
        return reply;
    }

    dbus::Reply callTyped(const char* method, const dbus::VariantMap& map)
    {
        dbus::Message message = m_client->newMethodCall(kReadService, kReadPath, kReadInterface, method);
        message.append(map);
        dbus::Reply reply;
        EXPECT_TRUE(callAndWait(m_loop, *m_client, message, reply)) << method << " was never answered";
        return reply;
    }

    base::EventLoop m_loop;
    std::unique_ptr<dbus::Connection> m_bus;
    std::unique_ptr<dbus::Connection> m_client;
    std::unique_ptr<dbus::Object> m_object;
    bool m_ready = false;
};

TEST_F(ReadShape, anUncheckedReadMakesAValueTheCallerNeverSent)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // A number where the handler reads a dictionary. The old code was answered
    // with an empty dictionary, which is what a caller that sent an empty
    // dictionary is answered with: the two cannot be told apart, and every
    // caller of Install reads the first as "options arrived".
    const dbus::Reply ignored = call("Discarded", dbus::Variant(int32_t(7)));
    ASSERT_FALSE(ignored.isError()) << "D-Bus refused the \"v\", so this shows nothing: "
                                    << ignored.error().name << ' ' << ignored.error().message;
    dbus::VariantMap invented;
    ASSERT_TRUE(ignored.read(invented));
    EXPECT_TRUE(invented.empty());

    // The checked read is the difference: the same call is refused as the form
    // problem it is.
    const dbus::Reply checked = call("Checked", dbus::Variant(int32_t(7)));
    ASSERT_TRUE(checked.isError()) << "the checked read answered a body it could not read";
    EXPECT_EQ(checked.error().name, installer::kErrorBadCall);
    EXPECT_EQ(checked.error().message, installer::kMessageBadCall);
}

TEST_F(ReadShape, aDictionaryInsideAVariantIsReadByNeither)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // Measured, and the reason the finding's severity is "misleading answer"
    // rather than "reachable hole": Mori's Message::read demands an exact
    // signature per argument (mori-toolkit src/base/dbus.h, dbus_types.h), and a
    // variant arrives with the signature "v" whatever it holds. A method that
    // declares "v" therefore cannot be handed a dictionary at all - the checked
    // read refuses it, and the discarded one is refused by D-Bus or answers the
    // empty map it made up. A loose declaration is not only unsafe, it does not
    // work, which is what the shipped "a{sv}" declarations are for.
    const dbus::VariantMap given {{"disk", dbus::Variant(std::string(kTarget))},
                                  {"host", dbus::Variant(std::string("mori-test"))}};
    for (const char* method : {"Checked", "Discarded"}) {
        const dbus::Reply reply = call(method, dbus::Variant(given));
        if (!reply.isError()) {
            dbus::VariantMap read;
            ASSERT_TRUE(reply.read(read)) << method;
            // The discarded read's answer: nothing, although the caller sent two
            // entries. That is the invented value the finding is about.
            EXPECT_TRUE(read.empty()) << method << " read a map out of a variant";
        }
        ::testing::Test::RecordProperty(std::string("variant_map_") + method,
                                        reply.isError() ? reply.error().name + " / " + reply.error().message
                                                        : std::string("answered 0 of 2 entries"));
    }
}

TEST_F(ReadShape, aWellFormedCallIsStillReadByBoth)
{
    if (!m_ready)
        GTEST_SKIP() << "No session bus";
    // The control that keeps the checked read honest. Against the declaration the
    // service really uses, a call that matches it is answered with what was sent,
    // by the checked handler exactly as by the old one - so the refusals recorded
    // elsewhere are refusals of malformed bodies, not a service that answers
    // nothing, and the fix preserves correct service behaviour.
    const dbus::VariantMap given {{"disk", dbus::Variant(std::string(kTarget))},
                                  {"host", dbus::Variant(std::string("mori-test"))}};
    for (const char* method : {"CheckedTyped", "DiscardedTyped"}) {
        const dbus::Reply reply = callTyped(method, given);
        ASSERT_FALSE(reply.isError()) << method << ": " << reply.error().name << ' '
                                     << reply.error().message;
        dbus::VariantMap read;
        ASSERT_TRUE(reply.read(read)) << method;
        ASSERT_EQ(read.size(), 2u) << method;
        EXPECT_EQ(read["disk"].get<std::string>().value_or(""), kTarget) << method;
        EXPECT_EQ(read["host"].get<std::string>().value_or(""), "mori-test") << method;
    }
}

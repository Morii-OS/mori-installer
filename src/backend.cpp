// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "backend.h"

#include "base/i18n.h"
#include "base/logging.h"

#include <chrono>
#include <optional>
#include <utility>

namespace dbus = cutefish::base::dbus;
using cutefish::i18n::tr;

static const cutefish::base::LogCategory kLog("cutefish.installer");

// What to say about a call that went wrong. An error carrying no message still
// says something, and the callers here read an empty string as "no error", so an
// error is never allowed to be reported as one.
static std::string errorText(const dbus::Reply& reply, std::string fallback)
{
    if (!reply.isError())
        return fallback;
    return reply.error().message.empty() ? reply.error().name : reply.error().message;
}

Backend::Backend(dbus::Connection* systemBus, dbus::Connection* sessionBus)
    : m_bus(systemBus)
{
    if (sessionBus) {
        m_keyboard = std::make_unique<dbus::Proxy>(sessionBus, "org.cutefish.Keyboard1", "/org/cutefish/Keyboard1",
                                                   "org.cutefish.Keyboard1");
        m_keyboard->setTimeout(std::chrono::seconds(5));
        m_screenSaver = std::make_unique<dbus::Proxy>(sessionBus, "org.freedesktop.ScreenSaver", "/ScreenSaver",
                                                      "org.freedesktop.ScreenSaver");
    }
    if (!m_bus)
        return;
    m_proxy = std::make_unique<dbus::Proxy>(m_bus, installer::kService, installer::kPath, installer::kInterface);
    // Authorization may ask for a password first.
    m_proxy->setInteractiveAuthorizationAllowed(true);
    m_proxy->setTimeout(std::chrono::minutes(5));
    m_progress = m_proxy->onSignal("Progress", [this](const dbus::Message& message) {
        std::string stage;
        double fraction = 0;
        if (m_running && message.read(stage, fraction) && onProgress)
            onProgress(stage, fraction);
    });
    m_finished = m_proxy->onSignal("Finished", [this](const dbus::Message& message) {
        bool success = false;
        std::string error;
        if (m_running && message.read(success, error))
            finish(success, error);
    });
    m_owner = m_bus->watchName(installer::kService, [this](const std::string& owner) {
        if (m_running && owner.empty())
            finish(false, tr("The installer service stopped unexpectedly."));
        m_ownerName = owner;
    });
}

Backend::~Backend()
{
    // A confirmation the window will not now use is given back rather than left
    // with the service until it runs out.
    abandonConfirmation();
}

void Backend::loadDisks(std::function<void(std::vector<DiskInfo> disks, std::string error)> done)
{
    if (!m_proxy) {
        done({}, tr("The system bus cannot be reached."));
        return;
    }
    m_disksCall = m_proxy->callAsync("GetDisks", [done](const dbus::Reply& reply) {
        std::vector<dbus::VariantMap> list;
        if (reply.isError() || !reply.read(list)) {
            done({}, errorText(reply, tr("The disks cannot be listed.")));
            return;
        }
        std::vector<DiskInfo> disks;
        for (const dbus::VariantMap& entry : list) {
            DiskInfo disk;
            const auto value = [&entry](const char* key) {
                const auto found = entry.find(key);
                return found == entry.end() ? dbus::Variant() : found->second;
            };
            disk.path = value("path").value<std::string>();
            disk.model = value("model").value<std::string>();
            disk.size = value("size").value<uint64_t>();
            disk.removable = value("removable").value<bool>();
            disks.push_back(std::move(disk));
        }
        done(std::move(disks), {});
    });
}

void Backend::loadLayout(const std::string& disk,
                         std::function<void(installer::DiskLayout layout, std::vector<std::string> fileSystems,
                                            std::string error)> done)
{
    if (!m_proxy) {
        done({}, {}, tr("The system bus cannot be reached."));
        return;
    }
    m_fileSystemsCall = m_proxy->callAsync("GetFileSystems", [this, disk, done](const dbus::Reply& reply) {
        std::vector<std::string> fileSystems;
        if (reply.isError() || !reply.read(fileSystems)) {
            done({}, {}, errorText(reply, tr("The file systems cannot be listed.")));
            return;
        }
        m_layoutCall = m_proxy->callAsync(
                "GetLayout",
                [done, fileSystems](const dbus::Reply& reply) {
                    dbus::VariantMap map;
                    std::optional<installer::DiskLayout> layout;
                    if (!reply.isError() && reply.read(map))
                        layout = installer::layoutFromMap(map);
                    if (!layout) {
                        done({}, {}, errorText(reply, tr("The partitions cannot be read.")));
                        return;
                    }
                    done(std::move(*layout), fileSystems, {});
                },
                disk);
    });
}

void Backend::loadKeyboardLayout(std::function<void(const std::string& layout)> done)
{
    if (!m_keyboard) {
        done({});
        return;
    }
    m_keyboardCall = m_keyboard->getPropertyAsync("layout", [done = std::move(done)](const dbus::Reply& reply) {
        const std::optional<dbus::Variant> layout = reply.value<dbus::Variant>();
        done(layout ? layout->value<std::string>() : std::string());
    });
}

void Backend::askAboutErase(const installer::Options& options,
                            std::function<void(std::string warning, bool erases, std::string error)> done)
{
    if (!m_proxy) {
        done({}, false, tr("The system bus cannot be reached."));
        return;
    }
    m_askCall = m_proxy->callAsync(
            "ConfirmErase",
            [this, done = std::move(done)](const dbus::Reply& reply) {
                std::string confirm;
                std::string warning;
                bool erases = false;
                if (reply.isError()) {
                    done({}, false, errorText(reply, {}));
                    return;
                }
                // The words, the flag saying whether anything is lost, and the
                // confirmation - or nothing was answered properly. An empty
                // sentence here would read as "nothing is lost".
                if (!reply.read(confirm, warning, erases)) {
                    CF_WARNING(kLog) << "cutefish-installer: ConfirmErase answered in a form that"
                                     << " could not be read";
                    done({}, false, tr("The installer service answered in a form that could not be read."));
                    return;
                }
                if (!confirm.empty()) {
                    // The service confirmed something nobody agreed to. Take it
                    // back; this call is a question, not an agreement.
                    CF_WARNING(kLog) << "cutefish-installer: an unacknowledged ConfirmErase was"
                                     << " given a confirmation, which is taken back";
                    m_proxy->send("CancelConfirmation", confirm);
                    done({}, false, tr("The installer service behaved unexpectedly; nothing was changed."));
                    return;
                }
                done(warning, erases, {});
            },
            installer::toMap(options), false);
}

void Backend::install(const installer::Options& options, std::function<void(std::string error)> done)
{
    if (!m_proxy) {
        done(tr("The system bus cannot be reached."));
        return;
    }
    m_running = true;
    if (!options.keyboardLayout.empty()) {
        sendConfirmation(options, std::move(done));
        return;
    }
    loadKeyboardLayout([this, options = options, done = std::move(done)](const std::string& layout) mutable {
        // Without one the installed system keeps the live system's.
        options.keyboardLayout = layout;
        sendConfirmation(options, std::move(done));
    });
}

// The disk is confirmed in the service's own words, which it has just read
// again, immediately before the installation those words authorise.
void Backend::sendConfirmation(const installer::Options& options, std::function<void(std::string error)> done)
{
    m_confirmCall = m_proxy->callAsync(
            "ConfirmErase",
            [this, options, done = std::move(done)](const dbus::Reply& reply) {
                std::string confirm;
                std::string warning;
                bool erases = false;
                if (reply.isError()) {
                    m_running = false;
                    done(errorText(reply, {}));
                    return;
                }
                if (!reply.read(confirm, warning, erases)) {
                    m_running = false;
                    CF_WARNING(kLog) << "cutefish-installer: ConfirmErase answered in a form that"
                                     << " could not be read";
                    done(tr("The installer service answered in a form that could not be read."));
                    return;
                }
                if (erases && confirm.empty()) {
                    // The service says something is erased and gives nothing to
                    // show anyone agreed to it. That is not an order to erase, and
                    // this end does not pretend otherwise.
                    m_running = false;
                    CF_WARNING(kLog) << "cutefish-installer: an erasure was confirmed with no"
                                     << " confirmation to show for it";
                    done(tr("The disk was not confirmed, so nothing was erased."));
                    return;
                }
                m_confirm = confirm;
                sendInstall(options, std::move(done));
            },
            installer::toMap(options), true);
}

void Backend::sendInstall(const installer::Options& options, std::function<void(std::string error)> done)
{
    m_installCall = m_proxy->callAsync(
            "Install",
            [this, done](const dbus::Reply& reply) {
                if (!reply.isError()) {
                    // The service took the confirmation with the call; there is
                    // nothing left to give back.
                    m_confirm.clear();
                    keepDisplayOn(true);
                    done({});
                    return;
                }
                m_running = false;
                // A refusal that spent nothing leaves a confirmation the user
                // agreed to and that nobody will use; a busy service is one such.
                abandonConfirmation();
                // An error with no message still says something: named by its
                // error, not answered as if the installation had started.
                done(errorText(reply, {}));
            },
            installer::toMap(options), m_confirm);
}

void Backend::abandonConfirmation()
{
    if (m_confirm.empty() || !m_proxy)
        return;
    const std::string confirm = std::exchange(m_confirm, std::string());
    CF_WARNING(kLog) << "cutefish-installer: giving back a confirmation that will not be used";
    m_proxy->send("CancelConfirmation", confirm);
}

void Backend::finish(bool success, const std::string& error)
{
    m_running = false;
    keepDisplayOn(false);
    if (onFinished)
        onFinished(success, error);
}

void Backend::keepDisplayOn(bool on)
{
    if (!m_screenSaver)
        return;
    if (!on) {
        if (m_screenSaverCookie)
            m_screenSaver->send("UnInhibit", std::exchange(m_screenSaverCookie, 0u));
        return;
    }
    if (m_screenSaverCookie || !m_screenSaverCall.isNull())
        return;
    m_screenSaverCall = m_screenSaver->callAsync(
            "Inhibit",
            [this](const dbus::Reply& reply) {
                dbus::PendingCall done = std::move(m_screenSaverCall);
                const std::optional<uint32_t> cookie = reply.value<uint32_t>();
                if (!cookie)
                    return;
                if (m_running)
                    m_screenSaverCookie = *cookie;
                else
                    m_screenSaver->send("UnInhibit", *cookie);
            },
            std::string("cutefish-installer"), std::string("Installing the system"));
}

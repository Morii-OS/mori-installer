// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "common/installer.h"
#include "common/partitioning.h"

#include "base/dbus.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

struct DiskInfo
{
    std::string path;
    std::string model;
    uint64_t size = 0;
    bool removable = false;
};

// The installer service on the system bus, which does the work as root. While
// it installs, the display stays on through the session's screen saver.
class Backend
{
public:
    explicit Backend(cutefish::base::dbus::Connection* systemBus,
                     cutefish::base::dbus::Connection* sessionBus = nullptr);
    ~Backend();

    // The disks, or the error that kept them back.
    void loadDisks(std::function<void(std::vector<DiskInfo> disks, std::string error)> done);
    // The disk's partitions and the file systems that can be made, or the
    // error that kept them back.
    void loadLayout(const std::string& disk,
                    std::function<void(installer::DiskLayout layout, std::vector<std::string> fileSystems,
                                       std::string error)> done);
    // The session's keyboard layout, empty when it is not known.
    void loadKeyboardLayout(std::function<void(const std::string& layout)> done);
    // What an installation on this disk would destroy, in the service's own
    // words. It asks; it does not agree to anything, so no confirmation is
    // issued, no authorization dialog is raised and no disk is written. The
    // `erases` is the service's answer, not a reading of the sentence: the
    // installer has nothing to show and nothing to be agreed to until both
    // arrive, and the error says why they did not.
    void askAboutErase(const installer::Options& options,
                       std::function<void(std::string warning, bool erases, std::string error)> done);
    // Starts the installation, with the session's keyboard layout when the
    // options have none; an error when it could not start. The service is asked
    // once more what would be lost and the answer is confirmed as agreed, which
    // is the only way a confirmation to erase can come into existence.
    void install(const installer::Options& options, std::function<void(std::string error)> done);
    bool isRunning() const { return m_running; }

    // While installing.
    std::function<void(const std::string& stage, double fraction)> onProgress;
    std::function<void(bool success, const std::string& error)> onFinished;

private:
    void sendInstall(const installer::Options& options, std::function<void(std::string error)> done);
    void sendConfirmation(const installer::Options& options, std::function<void(std::string error)> done);
    // Gives back a confirmation this end holds and will not now use.
    void abandonConfirmation();
    void finish(bool success, const std::string& error);
    void keepDisplayOn(bool on);

    cutefish::base::dbus::Connection* m_bus;
    std::unique_ptr<cutefish::base::dbus::Proxy> m_proxy;
    cutefish::base::dbus::PendingCall m_disksCall;
    cutefish::base::dbus::PendingCall m_layoutCall;
    cutefish::base::dbus::PendingCall m_fileSystemsCall;
    cutefish::base::dbus::PendingCall m_askCall;
    cutefish::base::dbus::PendingCall m_confirmCall;
    std::unique_ptr<cutefish::base::dbus::Proxy> m_keyboard;
    cutefish::base::dbus::PendingCall m_keyboardCall;
    cutefish::base::dbus::PendingCall m_installCall;
    cutefish::base::dbus::Match m_progress;
    cutefish::base::dbus::Match m_finished;
    cutefish::base::dbus::NameWatch m_owner;
    std::string m_ownerName;
    std::unique_ptr<cutefish::base::dbus::Proxy> m_screenSaver;
    cutefish::base::dbus::PendingCall m_screenSaverCall;
    uint32_t m_screenSaverCookie = 0;
    bool m_running = false;
    // The confirmation the service gave for the disk being installed on. Empty
    // when there is none: it is issued for one installation and spent by it, and
    // anything left over on the way out is given back rather than left for the
    // service to time out.
    std::string m_confirm;
};

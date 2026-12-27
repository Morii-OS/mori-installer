// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "authorization.h"
#include "disks.h"
#include "installjob.h"
#include "keepawake.h"

#include "base/dbus.h"
#include "base/timer.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

// org.cutefish.Installer: lists the disks the live system can go on and
// installs it on one, for an active local session that has been told, in words,
// what its data is about to cost. Works only from a live medium.
class InstallerService
{
public:
    struct Settings
    {
        InstallJob::Paths paths;
        // Listed instead of the disks found, such as loop devices, for tests.
        std::vector<std::string> testDisks;
        // A disk's partition table. The real one runs sfdisk and lsblk. A test
        // gives one of its own, because the gates have to be tested on a
        // machine that has no disk it is allowed to destroy.
        std::function<std::optional<installer::DiskLayout>(const std::string&)> readLayout;
        // Runs the installation. The real one does it on a thread with
        // InstallJob; a test records the call, so a gate can be shown to keep
        // the job from starting without anything being written to anything.
        std::function<std::string(const installer::Options&, const installer::PartitionPlan&)> runJob;
    };

    explicit InstallerService(Settings settings);
    ~InstallerService();

    bool exportTo(cutefish::base::dbus::Connection* bus);

    std::vector<Disk> disks() const;

    // Nothing called for a while and nothing being installed.
    std::function<void()> onIdle;

private:
    void getLayout(cutefish::base::dbus::MethodCall& call);
    // Says in words what `options` would destroy and hands out the confirmation
    // that Install has to be given to do it.
    void confirmErase(cutefish::base::dbus::MethodCall& call);
    void cancelConfirmation(cutefish::base::dbus::MethodCall& call);
    void install(cutefish::base::dbus::MethodCall& call);
    // Empty when the options can be installed; the partitions to make go
    // into `plan`.
    std::string checkOptions(const installer::Options& options, installer::PartitionPlan* plan) const;
    // What `options` and `plan` would do to the data already on the disk.
    installer::Destruction destructionOf(const installer::Options& options,
                                         const installer::PartitionPlan& plan) const;
    std::optional<installer::DiskLayout> layoutOf(const std::string& disk) const;
    // Runs the confirmed plan. `confirmed` is the fingerprint the caller was
    // shown and accepted; the disk is read again first, and a plan that no
    // longer matches what was confirmed is refused rather than run.
    void start(const installer::Options& options, const std::string& confirmed);
    void finished(const std::string& error);

    Settings m_settings;
    cutefish::base::Timer m_idleTimer;
    cutefish::base::dbus::Connection* m_bus = nullptr;
    std::unique_ptr<cutefish::base::dbus::Object> m_object;
    std::unique_ptr<KeepAwake> m_keepAwake;
    cutefish::base::dbus::PendingCall m_authorization;
    bool m_authorizing = false;
    bool m_running = false;
    std::thread m_thread;
    installer::ConfirmationGate m_gate;
};

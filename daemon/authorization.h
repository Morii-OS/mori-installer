// SPDX-FileCopyrightText: 2026 Mori OS Contributors
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace installer {

// What an installation is about to do to the data on a disk, stated once, so
// the words the user confirmed, the plan that is run and the token that proves
// it are all about the same thing.
struct Destruction
{
    std::string disk;
    uint64_t diskSize = 0;
    // The whole disk goes: no partition plan was given, or a new table is written.
    bool wholeDisk = false;
    // Existing partitions that are deleted or formatted, as the plan names them.
    std::vector<std::string> partitions;
    bool encrypted = false;

    // Anything here destroys data. An install into free space with no new table
    // and nothing formatted does not, and needs no confirmation.
    bool destroysData() const { return wholeDisk || !partitions.empty(); }

    // Stable text the token is bound to. Two of these differ when the disk, its
    // size, what is destroyed or the encryption differ - which is the whole
    // point: confirming one plan must not authorise another.
    std::string fingerprint() const;

    // The sentence a person has to have seen before the disk is written to.
    std::string warning() const;
};

// A confirmation that was asked for, shown and answered, and may be spent once.
//
// This is not an authorisation - polkit decides that - it is proof that someone
// asked the service what would be destroyed and accepted the answer, for this
// disk, from this connection, a moment ago. It is deliberately small and
// deliberately awkward: no erase happens without one, and one does not survive
// its use, a changed partition table, a second connection or a timeout.
class ConfirmationGate
{
public:
    // Monotonic seconds. Injectable so an expired confirmation can be tested
    // without waiting for one.
    using Clock = std::function<int64_t()>;

    explicit ConfirmationGate(Clock now = Clock());

    // How long a confirmation stays spendable, and how many may be outstanding.
    static constexpr int64_t kWindowSeconds = 300;
    static constexpr size_t kMaximumOutstanding = 8;

    // A token for `fingerprint`, held for `sender` (the caller's unique bus
    // name), or nothing when the system has no randomness to give - in which
    // case the caller must refuse the operation rather than wave it through.
    std::optional<std::string> issue(const std::string& sender, const std::string& fingerprint);

    // True once, for the right caller and the right plan. A token that does not
    // match is left alone, so a failed guess cannot burn a good confirmation;
    // a token that does match is removed here and cannot be used again.
    bool accept(const std::string& sender, const std::string& token, const std::string& fingerprint);

    // The caller changed its mind, or went back a page.
    bool cancel(const std::string& sender, const std::string& token);

    size_t outstanding();

private:
    struct Entry
    {
        std::string sender;
        std::string fingerprint;
        std::string token;
        int64_t expiresAt = 0;
    };

    void purge();

    Clock m_now;
    std::vector<Entry> m_entries;
};

// The polkit action whose defaults decide whether an active local session is
// asked for a password. Read from the file that ships, by the test.
inline constexpr char kInstallAction[] = "org.cutefish.installer.install";

// The errors this service answers with. The installer window shows the message
// of an error to the person using it, so they are written to be read aloud.
inline constexpr char kErrorBadCall[] = "org.freedesktop.DBus.Error.InvalidArgs";
inline constexpr char kErrorBusy[] = "org.cutefish.Installer.Error.Busy";
inline constexpr char kErrorNotConfirmed[] = "org.cutefish.Installer.Error.NotConfirmed";
inline constexpr char kErrorDenied[] = "org.freedesktop.DBus.Error.AccessDenied";
inline constexpr char kMessageBadCall[] = "The request could not be read; it is not in the form this service takes.";
inline constexpr char kMessageNotConfirmed[] =
        "The disk was not confirmed, or the confirmation has run out; look at the disk again.";

// What the shipped polkit policy has to say, as a check rather than a hope:
// `allow_any` and `allow_inactive` deny, and `allow_active` is not the bare
// "yes" that lets any process in the session wipe a disk without anyone being
// asked. Returns the problems; empty means the policy is as it should be.
std::vector<std::string> checkPolicyText(const std::string& xml);

} // namespace installer

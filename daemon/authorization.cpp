// SPDX-FileCopyrightText: 2026 Mori OS Contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "authorization.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <sys/random.h>
#include <time.h>

namespace installer {

static int64_t monotonicSeconds()
{
    timespec at {};
    clock_gettime(CLOCK_MONOTONIC, &at);
    return int64_t(at.tv_sec);
}

std::string Destruction::fingerprint() const
{
    std::string text = "disk=" + disk + "\nsize=" + std::to_string(diskSize) + "\nwhole=" + (wholeDisk ? "1" : "0")
            + "\nencrypted=" + (encrypted ? "1" : "0") + "\ndestroyed=";
    for (size_t i = 0; i < partitions.size(); ++i)
        text += (i ? "," : "") + partitions[i];
    return text;
}

std::string Destruction::warning() const
{
    if (!destroysData())
        return "Nothing on " + disk + " is erased; the new partitions are made in its free space.";
    std::string text;
    if (wholeDisk)
        text = "Everything on " + disk + " will be erased. This cannot be undone.";
    else {
        text = "The contents of ";
        for (size_t i = 0; i < partitions.size(); ++i)
            text += (i ? ", " : "") + partitions[i];
        text += " will be erased. This cannot be undone.";
    }
    if (encrypted)
        text += " The disk is then encrypted with the password that was given, which cannot be recovered for you.";
    return text;
}

ConfirmationGate::ConfirmationGate(Clock now)
    : m_now(now ? std::move(now) : Clock(monotonicSeconds))
{
}

std::optional<std::string> ConfirmationGate::issue(const std::string& sender, const std::string& fingerprint)
{
    std::array<unsigned char, 16> bytes {};
    // 128 bits from the kernel. A confirmation whose token can be guessed is a
    // confirmation that was never needed, so no randomness means no token, and
    // no token means the erase is refused.
    if (getrandom(bytes.data(), bytes.size(), 0) != ssize_t(bytes.size()))
        return std::nullopt;

    purge();
    // Oldest first: a caller that asks and never answers cannot push every
    // other caller's confirmation out of the way.
    if (m_entries.size() >= kMaximumOutstanding)
        m_entries.erase(m_entries.begin());

    std::string token = "mori-";
    static constexpr char hex[] = "0123456789abcdef";
    for (const unsigned char byte : bytes) {
        token += hex[byte >> 4];
        token += hex[byte & 0xf];
    }
    m_entries.push_back({sender, fingerprint, token, m_now() + kWindowSeconds});
    return token;
}

bool ConfirmationGate::accept(const std::string& sender, const std::string& token, const std::string& fingerprint)
{
    purge();
    if (token.empty())
        return false;
    for (size_t i = 0; i < m_entries.size(); ++i) {
        const Entry& entry = m_entries[i];
        // All three have to match: the connection that asked, the plan it was
        // shown, and the token it was given. A wrong token is left in place, so
        // guessing cannot spend a confirmation the caller does have.
        if (entry.sender != sender || entry.fingerprint != fingerprint || entry.token != token)
            continue;
        m_entries.erase(m_entries.begin() + long(i));
        return true;
    }
    return false;
}

bool ConfirmationGate::cancel(const std::string& sender, const std::string& token)
{
    for (size_t i = 0; i < m_entries.size(); ++i) {
        if (m_entries[i].sender == sender && m_entries[i].token == token) {
            m_entries.erase(m_entries.begin() + long(i));
            return true;
        }
    }
    return false;
}

size_t ConfirmationGate::outstanding()
{
    purge();
    return m_entries.size();
}

void ConfirmationGate::purge()
{
    const int64_t now = m_now();
    std::erase_if(m_entries, [now](const Entry& entry) { return entry.expiresAt < now; });
}

std::vector<std::string> checkPolicyText(const std::string& xml)
{
    std::vector<std::string> problems;

    const std::string open = "<action id=\"" + std::string(kInstallAction) + "\">";
    const size_t start = xml.find(open);
    if (start == std::string::npos)
        return {"no <action id=\"" + std::string(kInstallAction) + "\"> in the policy"};
    const size_t end = xml.find("</action>", start);
    if (end == std::string::npos)
        return {"the " + std::string(kInstallAction) + " action is never closed"};
    const std::string action = xml.substr(start, end - start);

    // The text of <tag>...</tag> inside the action, without the whitespace a
    // formatted XML file puts around it.
    auto value = [&action](const std::string& tag) -> std::optional<std::string> {
        const std::string from = "<" + tag + ">";
        const std::string to = "</" + tag + ">";
        const size_t at = action.find(from);
        if (at == std::string::npos)
            return std::nullopt;
        const size_t until = action.find(to, at);
        if (until == std::string::npos)
            return std::nullopt;
        std::string text = action.substr(at + from.size(), until - at - from.size());
        text.erase(std::remove_if(text.begin(), text.end(),
                                  [](unsigned char c) { return std::isspace(c) != 0; }),
                   text.end());
        return text;
    };

    for (const char* tag : {"allow_any", "allow_inactive"}) {
        const std::optional<std::string> got = value(tag);
        if (!got)
            problems.push_back(std::string(tag) + " is missing");
        else if (*got != "no")
            problems.push_back(std::string(tag) + " is \"" + *got + "\", it has to be \"no\"");
    }

    static constexpr std::array<const char *, 5> asksSomeone {
            "no", "auth_self", "auth_self_keep", "auth_admin", "auth_admin_keep"};
    const std::optional<std::string> active = value("allow_active");
    if (!active)
        problems.push_back("allow_active is missing");
    else if (*active == "yes")
        problems.push_back("allow_active is \"yes\": every process in an active local session may erase a "
                           "disk without anyone being asked");
    else if (std::find(asksSomeone.begin(), asksSomeone.end(), *active) == asksSomeone.end())
        problems.push_back("allow_active is \"" + *active + "\", which is not a polkit identity");

    if (!value("message"))
        problems.push_back("the action has no message, so an authentication dialog would have nothing to say");
    return problems;
}

} // namespace installer

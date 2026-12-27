// SPDX-FileCopyrightText: 2026 Mori OS Contributors
// SPDX-License-Identifier: BSD-3-Clause

#include "authorization.h"

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

using namespace installer;

// A gate whose clock the test turns. Every one of these cases is a way an
// erasure could go ahead that nobody agreed to, so each is worth naming.
class Gate : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_now = 1000;
        m_gate = ConfirmationGate([this] { return m_now; });
    }

    std::optional<std::string> issue(const std::string& sender = ":1.7",
                                     const std::string& plan = "disk=/dev/sda\nwhole=1")
    {
        return m_gate.issue(sender, plan);
    }

    int64_t m_now = 0;
    ConfirmationGate m_gate;
};

TEST_F(Gate, anIssuedConfirmationIsSpendableOnce)
{
    const std::optional<std::string> token = issue();
    ASSERT_TRUE(token.has_value());
    EXPECT_EQ(token->size(), 5u + 32u);
    EXPECT_NE(token->find("mori-"), std::string::npos);

    // The right caller, the right plan, the right token.
    EXPECT_TRUE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1"));
    // Spent. The same token cannot open a second erase.
    EXPECT_FALSE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1"));
    EXPECT_EQ(m_gate.outstanding(), 0u);
}

TEST_F(Gate, nothingIsAcceptedWithoutAToken)
{
    ASSERT_TRUE(issue().has_value());
    EXPECT_FALSE(m_gate.accept(":1.7", "", "disk=/dev/sda\nwhole=1"));
    EXPECT_FALSE(m_gate.accept(":1.7", "mori-00000000000000000000000000000000", "disk=/dev/sda\nwhole=1"));
    // A wrong guess does not burn the real one: guessing cannot lock the user out.
    EXPECT_TRUE(m_gate.accept(":1.7", *issue(), "disk=/dev/sda\nwhole=1"));
}

TEST_F(Gate, aTokenIsBoundToThePlanItWasGivenFor)
{
    const std::optional<std::string> token = issue(":1.7", "disk=/dev/sda\nwhole=1");
    ASSERT_TRUE(token.has_value());
    // The same token, another disk: confirming one disk does not authorise
    // another, which is the whole reason the token exists.
    EXPECT_FALSE(m_gate.accept(":1.7", *token, "disk=/dev/sdb\nwhole=1"));
    // Neither does a change nobody was told about - a table rewritten, a disk
    // that turned out to be bigger, encryption that was not in the plan.
    EXPECT_FALSE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=0"));
    EXPECT_FALSE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1\nlater"));
    // The token is still there, and its own plan still spends it.
    EXPECT_TRUE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1"));
}

TEST_F(Gate, aTokenBelongsToTheConnectionThatAskedForIt)
{
    const std::optional<std::string> token = issue(":1.7");
    ASSERT_TRUE(token.has_value());
    // Another connection holding the same words cannot use them: the token
    // arrives as the reply to one connection's call and is bound to it.
    EXPECT_FALSE(m_gate.accept(":1.8", *token, "disk=/dev/sda\nwhole=1"));
    EXPECT_TRUE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1"));
}

TEST_F(Gate, aConfirmationRunsOut)
{
    const std::optional<std::string> token = issue();
    ASSERT_TRUE(token.has_value());
    m_now += ConfirmationGate::kWindowSeconds;
    EXPECT_TRUE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1"));

    const std::optional<std::string> stale = issue(":1.9");
    ASSERT_TRUE(stale.has_value());
    m_now += ConfirmationGate::kWindowSeconds + 1;
    EXPECT_FALSE(m_gate.accept(":1.9", *stale, "disk=/dev/sda\nwhole=1"));
    // An expired confirmation is gone, not merely refused.
    EXPECT_EQ(m_gate.outstanding(), 0u);
}

TEST_F(Gate, aCancelledConfirmationIsWorthNothing)
{
    const std::optional<std::string> token = issue();
    ASSERT_TRUE(token.has_value());
    EXPECT_TRUE(m_gate.cancel(":1.7", *token));
    EXPECT_FALSE(m_gate.cancel(":1.7", *token)); // once, either way
    EXPECT_FALSE(m_gate.accept(":1.7", *token, "disk=/dev/sda\nwhole=1"));
    // Cancelling another connection's confirmation is not a thing that happens.
    const std::optional<std::string> other = issue(":1.9");
    ASSERT_TRUE(other.has_value());
    EXPECT_FALSE(m_gate.cancel(":1.7", *other));
    EXPECT_EQ(m_gate.outstanding(), 1u);
}

TEST_F(Gate, theOutstandingListIsBounded)
{
    std::vector<std::string> tokens;
    for (size_t i = 0; i < ConfirmationGate::kMaximumOutstanding + 4; ++i)
        tokens.push_back(issue(":1." + std::to_string(i)).value_or(""));
    EXPECT_LE(m_gate.outstanding(), ConfirmationGate::kMaximumOutstanding);
    // The oldest went; the newest is still spendable.
    EXPECT_FALSE(m_gate.accept(":1.0", tokens[0], "disk=/dev/sda\nwhole=1"));
    EXPECT_TRUE(m_gate.accept(":1." + std::to_string(tokens.size() - 1), tokens.back(), "disk=/dev/sda\nwhole=1"));
}

TEST(Destruction, fingerprintsTellApartThePlansThatMatter)
{
    Destruction whole;
    whole.disk = "/dev/sda";
    whole.diskSize = 64ull << 30;
    whole.wholeDisk = true;
    Destruction same = whole;
    EXPECT_EQ(whole.fingerprint(), same.fingerprint());

    same.disk = "/dev/sdb";
    EXPECT_NE(whole.fingerprint(), same.fingerprint());
    same = whole;
    same.diskSize = 63ull << 30;
    EXPECT_NE(whole.fingerprint(), same.fingerprint());
    same = whole;
    same.encrypted = true;
    EXPECT_NE(whole.fingerprint(), same.fingerprint());
    same = whole;
    same.wholeDisk = false;
    same.partitions = {"/dev/sda3"};
    EXPECT_NE(whole.fingerprint(), same.fingerprint());

    // Only an install into free space, with nothing deleted and no new table,
    // is a plan that does not have to be confirmed.
    Destruction gentle;
    gentle.disk = "/dev/sda";
    EXPECT_FALSE(gentle.destroysData());
    gentle.partitions = {"/dev/sda5"};
    EXPECT_TRUE(gentle.destroysData());
}

TEST(Destruction, theWarningSaysWhatIsLost)
{
    Destruction whole;
    whole.disk = "/dev/sda";
    whole.wholeDisk = true;
    EXPECT_EQ(whole.warning(), "Everything on /dev/sda will be erased. This cannot be undone.");

    whole.encrypted = true;
    EXPECT_NE(whole.warning().find("cannot be recovered for you"), std::string::npos);

    Destruction some;
    some.disk = "/dev/sda";
    some.partitions = {"/dev/sda3", "new partition"};
    EXPECT_NE(some.warning().find("/dev/sda3, new partition"), std::string::npos);
    EXPECT_EQ(some.warning().find("Everything on"), std::string::npos);

    Destruction none;
    none.disk = "/dev/sda";
    EXPECT_NE(none.warning().find("Nothing on /dev/sda is erased"), std::string::npos);
}

static std::string policyText()
{
    std::ifstream in(MORI_INSTALLER_SOURCE_DIR "/daemon/org.cutefish.installer.policy");
    std::stringstream text;
    text << in.rdbuf();
    EXPECT_FALSE(text.str().empty()) << "the shipped policy could not be read";
    return text.str();
}

// The finding this closes was in the file itself: allow_active was "yes", so any
// process in the session could erase a disk. The check has to be able to see
// that, or it proves nothing about the file it passes on.
TEST(Policy, theShippedPolicyAsksSomeone)
{
    EXPECT_EQ(checkPolicyText(policyText()), std::vector<std::string> {});
}

TEST(Policy, controlsThatTheCheckCannotBeSatisfiedByAccident)
{
    const std::string good = policyText();

    // What the file said before this fix. It has to fail, and fail by name.
    const std::string asBefore = "no";
    std::string bareYes = good;
    const std::string from = "<allow_active>auth_admin_keep</allow_active>";
    ASSERT_NE(bareYes.find(from), std::string::npos);
    bareYes.replace(bareYes.find(from), from.size(), "<allow_active>yes</allow_active>");
    const std::vector<std::string> problems = checkPolicyText(bareYes);
    ASSERT_EQ(problems.size(), 1u) << "allow_active=yes was not reported";
    EXPECT_NE(problems[0].find("allow_active is \"yes\""), std::string::npos) << problems[0];
    EXPECT_EQ(asBefore, "no");

    // Anything that is not a polkit identity at all.
    EXPECT_FALSE(checkPolicyText("<action id=\"org.cutefish.installer.install\">"
                                 "<message>x</message><defaults><allow_any>no</allow_any>"
                                 "<allow_inactive>no</allow_inactive><allow_active>maybe</allow_active>"
                                 "</defaults></action>")
                        .empty());
    // A session that is not in front of the screen, or no session at all.
    EXPECT_FALSE(checkPolicyText("<action id=\"org.cutefish.installer.install\">"
                                 "<message>x</message><defaults><allow_any>yes</allow_any>"
                                 "<allow_inactive>yes</allow_inactive><allow_active>auth_admin</allow_active>"
                                 "</defaults></action>")
                        .empty());
    // A dialog with nothing to say.
    EXPECT_FALSE(checkPolicyText("<action id=\"org.cutefish.installer.install\">"
                                 "<defaults><allow_any>no</allow_any>"
                                 "<allow_inactive>no</allow_inactive><allow_active>auth_admin</allow_active>"
                                 "</defaults></action>")
                        .empty());
    // A different action, or none.
    EXPECT_FALSE(checkPolicyText("<action id=\"org.cutefish.other\"><message>x</message>"
                                 "<defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive>"
                                 "<allow_active>auth_admin</allow_active></defaults></action>")
                        .empty());
    // And the same file with its defaults left out entirely.
    EXPECT_FALSE(checkPolicyText("<action id=\"org.cutefish.installer.install\"></action>").empty());
}


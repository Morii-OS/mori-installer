// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include "components.h"

#include "common/installer.h"

#include <functional>
#include <string>

namespace cutefish::ui {
class Switch;
}

// Whether the disk is encrypted, and the password that unlocks it when the
// computer starts.
class EncryptionPage : public Page
{
public:
    EncryptionPage();

    void setEncrypted(bool encrypted);
    // Off, or a password that can be used typed twice.
    bool isComplete() const;
    void fill(installer::Options& options) const;
    void focusFirstField();
    void takeStateFrom(const EncryptionPage& other);

    std::function<void()> onChanged;
    // Enter in the last field.
    std::function<void()> onAccepted;

    double contentHeight() const override;

protected:
    void layoutContent() override;

private:
    std::string problem() const;
    void changed();

    FormCard* m_card;
    cutefish::ui::Label* m_switchCaption;
    cutefish::ui::Switch* m_switch;
    cutefish::ui::Label* m_passwordCaption;
    cutefish::ui::TextField* m_password;
    cutefish::ui::TextField* m_confirm;
    cutefish::ui::Label* m_message;
};

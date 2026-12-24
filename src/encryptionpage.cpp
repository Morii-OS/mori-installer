// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "encryptionpage.h"

#include "base/i18n.h"
#include "ui/cell_layout.h"
#include "ui/color_provider.h"
#include "ui/switch.h"
#include "ui/text_field.h"
#include "ui/theme.h"

#include <algorithm>
#include <cmath>

using namespace cutefish::ui;
using cutefish::i18n::format;
using cutefish::i18n::tr;

EncryptionPage::EncryptionPage()
{
    setThemeIcon("preferences-desktop-screensaver");
    setTitle(tr("Disk Encryption"));
    setSubtitle(tr("Keeps your files private if the computer is lost or stolen."));

    m_card = content()->addChild<FormCard>();
    m_card->setRowSeparators(kFormRowHeight);
    // TRANSLATORS: Beside a switch.
    m_switchCaption = addLabel(m_card, tr("Encrypt the disk"), 14);
    m_switch = m_card->addChild<Switch>();
    m_switch->setPadding({});
    // TRANSLATORS: The password that unlocks the encrypted disk, not the account's.
    m_passwordCaption = addLabel(m_card, tr("Disk password"), 14);
    m_password = m_card->addTextField();
    m_confirm = m_card->addTextField();
    m_confirm->setPlaceholder(tr("Verify"));
    for (TextField* field : {m_password, m_confirm}) {
        field->setEchoMode(TextField::EchoMode::Password);
        field->setMaximumLength(int(installer::kMaximumEncryptionPassword));
        field->onTextEdited = [this] { changed(); };
    }
    m_message = addLabel(content(), {}, 12);
    m_message->setWrap(true);
    m_message->setTextAlignment(Label::TextAlignment::Center);

    m_switch->onToggled = [this](bool on) {
        changed();
        if (on)
            m_password->setFocus();
    };
    m_password->onAccepted = [this] { m_confirm->setFocus(); };
    m_confirm->onAccepted = [this] {
        if (isComplete() && onAccepted)
            onAccepted();
    };
    changed();
}

void EncryptionPage::setEncrypted(bool encrypted)
{
    m_switch->setChecked(encrypted);
    changed();
}

std::string EncryptionPage::problem() const
{
    const std::string& password = m_password->text();
    const std::string& confirm = m_confirm->text();
    if (std::any_of(password.begin(), password.end(), [](char c) { return c < ' ' || c > '~'; }))
        return tr("Use only the letters A–Z, digits and common symbols: other characters cannot be typed when the "
                  "computer starts.");
    // Not before the first typing is over.
    if (!confirm.empty() && password.size() < installer::kMinimumEncryptionPassword)
        return format(tr("The password needs at least {count} characters."),
                      {{"count", std::to_string(installer::kMinimumEncryptionPassword)}});
    if (!confirm.empty() && !password.starts_with(confirm))
        return tr("The passwords do not match.");
    return {};
}

bool EncryptionPage::isComplete() const
{
    if (!m_switch->isChecked())
        return true;
    return installer::isValidEncryptionPassword(m_password->text()) && m_password->text() == m_confirm->text();
}

void EncryptionPage::fill(installer::Options& options) const
{
    options.encryptionPassword = m_switch->isChecked() ? m_password->text() : std::string();
}

void EncryptionPage::focusFirstField()
{
    if (m_switch->isChecked())
        m_password->setFocus();
}

void EncryptionPage::takeStateFrom(const EncryptionPage& other)
{
    m_switch->setChecked(other.m_switch->isChecked());
    m_password->setText(other.m_password->text());
    m_confirm->setText(other.m_confirm->text());
    changed();
}

void EncryptionPage::changed()
{
    const bool on = m_switch->isChecked();
    for (View* view : std::initializer_list<View*> {m_passwordCaption, m_password, m_confirm, m_message})
        view->setVisible(on);
    const std::string problem = this->problem();
    m_message->setText(!problem.empty() ? problem
                                        : std::string(tr("You type this password each time the computer starts. If you "
                                                         "forget it, your files cannot be recovered.")));
    m_message->setColor(problem.empty() ? Theme::current().disabledText : ColorRecipe(accent::red));
    requestLayout();
    if (onChanged)
        onChanged();
}

// The room both rows and a message of two lines take, on or off, so that the
// switch stays where it is.
double EncryptionPage::contentHeight() const
{
    return 2 * kFormRowHeight + kMessageGap + 2 * m_message->sizeHint().height;
}

void EncryptionPage::layoutContent()
{
    const double width = content()->geometry().width;
    const bool on = m_switch->isChecked();
    m_card->setGeometry({0, 0, width, (on ? 2 : 1) * kFormRowHeight});

    const SizeF switchSize = m_switch->sizeHint();
    m_switch->setGeometry({width - kCardPadding - switchSize.width,
                           rounding::centeredStart(kFormRowHeight, switchSize.height), switchSize.width,
                           switchSize.height});
    const SizeF switchCaption = m_switchCaption->sizeHint();
    m_switchCaption->setGeometry({kCardPadding, rounding::centeredStart(kFormRowHeight, switchCaption.height),
                                  switchCaption.width, switchCaption.height});

    const SizeF caption = m_passwordCaption->sizeHint();
    const double fieldLeft = kCardPadding + caption.width + kFormCaptionGap;
    const double fieldTop = kFormRowHeight + rounding::centeredStart(kFormRowHeight, kFieldHeight);
    m_card->setPairGeometry(m_password, m_confirm, {fieldLeft, fieldTop, width - kCardPadding - fieldLeft, kFieldHeight},
                            on);
    m_passwordCaption->setGeometry({kCardPadding, fieldTop + m_password->baseline() - m_passwordCaption->baselineOffset(),
                                    caption.width, caption.height});
    m_message->setGeometry({0, 2 * kFormRowHeight + kMessageGap, width, m_message->heightForWidth(width)});
}

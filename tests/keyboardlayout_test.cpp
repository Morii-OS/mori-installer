// SPDX-FileCopyrightText: 2026 Reion Wong <reionwong@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

#include "backend.h"
#include "components.h"
#include "encryptionpage.h"
#include "installerwindow.h"
#include "pages.h"

#include "base/dbus.h"
#include "base/event_loop.h"
#include "ui/application.h"
#include "ui/test_input.h"
#include "ui/text_field.h"

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace cutefish;

static bool runUntil(base::EventLoop& loop, const std::function<bool()>& done)
{
    if (done())
        return true;
    const int check = loop.startTimer(std::chrono::milliseconds(5), true, [&] {
        if (done())
            loop.quit();
    });
    const int timeout = loop.startTimer(std::chrono::seconds(5), false, [&] { loop.quit(); });
    loop.run();
    loop.stopTimer(check);
    loop.stopTimer(timeout);
    return done();
}

static void clickContinue(InstallerWindow& window, InstallerWindow::Step step)
{
    window.showStep(step);
    window.window().grab();
    ui::TestInput::click(window.window(),
                         {kWindowWidth - kWindowMargin - 20, kWindowHeight - kWindowMargin - kButtonHeight / 2});
}

// The disk password is asked for with the layout it was typed with, whatever
// the session changed to before the installation.
TEST(KeyboardLayout, isTheOneOfTheDiskPassword)
{
    int argc = 1;
    char name[] = "installer-tests";
    char* argv[] = {name, nullptr};
    ui::Application app(argc, argv, ui::Application::Platform::Headless);
    base::EventLoop& loop = app.loop();
    const auto open = [&loop] { return base::dbus::Connection::open(base::dbus::Connection::Bus::Session, &loop); };
    const std::unique_ptr<base::dbus::Connection> services = open();
    const std::unique_ptr<base::dbus::Connection> bus = open();
    if (!services || !bus)
        GTEST_SKIP() << "No session bus";

    std::string layout = "us";
    int layoutReads = 0;
    base::dbus::Object keyboard(services.get(), "/org/cutefish/Keyboard1", "org.cutefish.Keyboard1");
    keyboard.addProperty("layout", [&] {
        ++layoutReads;
        return layout;
    });
    std::optional<installer::Options> received;
    // The service is asked what the disk holds, and how often it is agreed to,
    // and what the installation is ordered to carry.
    int asked = 0;
    int agreed = 0;
    std::string carried;
    base::dbus::Object service(services.get(), installer::kPath, installer::kInterface);
    service.addMethod(
            "Install",
            [&received, &carried](const base::dbus::VariantMap& map, const std::string& confirm) {
                received = installer::optionsFromMap(map);
                carried = confirm;
            },
            {{"options", "confirm"}, {}});
    service.addMethod(
            "ConfirmErase",
            [&asked, &agreed](const base::dbus::VariantMap& map, bool acknowledge) {
                // What is lost, in the service's own sentence, and the
                // confirmation that only an acknowledged call is given. A real
                // service reads the disk for the first and issues one for the
                // second; this one says the same thing in the same shape.
                const std::string disk = map.count("disk")
                        ? map.at("disk").get<std::string>().value_or("?")
                        : std::string("?");
                if (acknowledge)
                    ++agreed;
                else
                    ++asked;
                return std::make_tuple(acknowledge ? std::string("mori-test-confirmation") : std::string(),
                                       "Everything on " + disk + " will be erased. This cannot be undone.", true);
            },
            {{"options", "acknowledge"}, {"confirm", "warning", "erases"}});
    ASSERT_TRUE(keyboard.publish());
    ASSERT_TRUE(service.publish());
    if (!services->requestName("org.cutefish.Keyboard1"))
        GTEST_SKIP() << "The session's own keyboard service is on this bus";
    ASSERT_TRUE(services->requestName(installer::kService));

    Backend backend(bus.get(), bus.get());
    InstallerWindow window(backend);
    window.window().show();
    window.diskPage()->setDisks({{"/dev/sda", "Disk A", 64'000'000'000, false}}, "/dev/sda");
    ASSERT_TRUE(window.timeZonePage()->selectedZone());

    EncryptionPage* encryption = window.encryptionPage();
    encryption->setEncrypted(true);
    std::vector<ui::TextField*> fields;
    const std::function<void(ui::View*)> find = [&](ui::View* view) {
        if (auto* field = dynamic_cast<ui::TextField*>(view))
            fields.push_back(field);
        for (const auto& child : view->children())
            find(child.get());
    };
    find(encryption);
    for (ui::TextField* field : fields)
        field->setText("correct horse");

    const ui::PointF primary {kWindowWidth - kWindowMargin - 20, kWindowHeight - kWindowMargin - kButtonHeight / 2};
    clickContinue(window, InstallerWindow::Step::Encryption);
    // Replies on one connection come in order: with this one the window has its own.
    const base::dbus::Proxy keyboardProxy(bus.get(), "org.cutefish.Keyboard1", "/org/cutefish/Keyboard1",
                                          "org.cutefish.Keyboard1");
    const auto settle = [&] {
        bool answered = false;
        const base::dbus::PendingCall call =
                keyboardProxy.getPropertyAsync("layout", [&answered](const base::dbus::Reply&) { answered = true; });
        return runUntil(loop, [&answered] { return answered; });
    };
    ASSERT_TRUE(settle());
    EXPECT_EQ(layoutReads, 2);
    layout = "ru";
    // Back, and on again with the password as it was.
    clickContinue(window, InstallerWindow::Step::Encryption);
    ASSERT_TRUE(settle());
    // On to the summary, which asks the service what the disk will cost.
    clickContinue(window, InstallerWindow::Step::TimeZone);
    ASSERT_TRUE(runUntil(loop, [&] { return window.summaryPage()->asked(); }));
    ASSERT_EQ(asked, 1);
    EXPECT_EQ(agreed, 0) << "the summary page agreed to an erasure by itself";
    // The sentence on the page is the one the service gave, not one the page
    // wrote for itself, and nothing is agreed to until it is ticked.
    EXPECT_EQ(window.summaryPage()->words(),
              "Everything on /dev/sda will be erased. This cannot be undone.");
    EXPECT_TRUE(window.summaryPage()->erases());
    EXPECT_FALSE(window.summaryPage()->agreed());

    // Without the tick the button does nothing: the disk is not written to, and
    // the service is not even asked to confirm.
    window.showStep(InstallerWindow::Step::Summary);
    window.window().grab();
    ui::TestInput::click(window.window(), primary);
    ASSERT_TRUE(settle());
    EXPECT_FALSE(received.has_value()) << "an installation started without the agreement";
    EXPECT_EQ(agreed, 0);

    // Ticked, it goes: the erasure is agreed to and the installation carries that.
    window.summaryPage()->setAgreed(true);
    EXPECT_TRUE(window.summaryPage()->agreed());
    ui::TestInput::click(window.window(), primary);
    ASSERT_TRUE(runUntil(loop, [&] { return received.has_value(); }));
    EXPECT_EQ(agreed, 1);
    // The installation carries the confirmation the agreement produced - that is
    // what the service's gate is spent on, and an Install without it is refused.
    EXPECT_EQ(carried, "mori-test-confirmation");
    EXPECT_EQ(received->encryptionPassword, "correct horse");
    EXPECT_EQ(received->keyboardLayout, "us");

    // Nothing has to be typed again without encryption: the layout in use. The
    // summary is asked again on the way back, and agreed to again.
    received.reset();
    asked = 0;
    agreed = 0;
    window.summaryPage()->setAgreed(false);
    encryption->setEncrypted(false);
    clickContinue(window, InstallerWindow::Step::Encryption);
    ASSERT_TRUE(settle());
    layout = "de-neo";
    clickContinue(window, InstallerWindow::Step::TimeZone);
    ASSERT_TRUE(runUntil(loop, [&] { return window.summaryPage()->asked(); }));
    EXPECT_EQ(asked, 1) << "the summary was shown without asking the service again";
    window.summaryPage()->setAgreed(true);
    window.showStep(InstallerWindow::Step::Summary);
    window.window().grab();
    ui::TestInput::click(window.window(), primary);
    ASSERT_TRUE(runUntil(loop, [&] { return received.has_value(); }));
    EXPECT_EQ(agreed, 1);
    EXPECT_EQ(carried, "mori-test-confirmation");
    EXPECT_EQ(received->encryptionPassword, "");
    EXPECT_EQ(received->keyboardLayout, "de-neo");
}

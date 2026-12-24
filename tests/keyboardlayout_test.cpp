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
    base::dbus::Object service(services.get(), installer::kPath, installer::kInterface);
    service.addMethod("Install", [&received](const base::dbus::VariantMap& map) {
        received = installer::optionsFromMap(map);
    });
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
    clickContinue(window, InstallerWindow::Step::Summary);
    ASSERT_TRUE(runUntil(loop, [&] { return received.has_value(); }));
    EXPECT_EQ(received->encryptionPassword, "correct horse");
    EXPECT_EQ(received->keyboardLayout, "us");

    // Nothing has to be typed again without encryption: the layout in use.
    received.reset();
    encryption->setEncrypted(false);
    clickContinue(window, InstallerWindow::Step::Encryption);
    ASSERT_TRUE(settle());
    layout = "de-neo";
    clickContinue(window, InstallerWindow::Step::Summary);
    ASSERT_TRUE(runUntil(loop, [&] { return received.has_value(); }));
    EXPECT_EQ(received->encryptionPassword, "");
    EXPECT_EQ(received->keyboardLayout, "de-neo");
}

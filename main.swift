import AppKit
import Network
import Security
import ServiceManagement

let keychainService = "ucla-wifi"
let logURL = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Logs/ucla-wifi-login.log")

// Creates the log only when it's missing. createFile replaces an existing
// file, which used to empty the log on every check.
func appendLog(_ line: String) {
    ensureLog()
    let f = DateFormatter()
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
    guard let h = try? FileHandle(forWritingTo: logURL) else { return }
    h.seekToEndOfFile()
    h.write(Data("\(f.string(from: Date())) \(line)\n".utf8))
    try? h.close()
}

func ensureLog() {
    if !FileManager.default.fileExists(atPath: logURL.path) {
        FileManager.default.createFile(atPath: logURL.path, contents: nil, attributes: nil)
    }
}

// MARK: - Keychain

enum Keychain {
    static func load() -> (user: String, password: String)? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let dict = item as? [String: Any],
              let user = dict[kSecAttrAccount as String] as? String,
              let data = dict[kSecValueData as String] as? Data,
              let password = String(data: data, encoding: .utf8)
        else { return nil }
        return (user, password)
    }

    @discardableResult
    static func save(user: String, password: String) -> Bool {
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
        ]
        SecItemDelete(base as CFDictionary)
        var add = base
        add[kSecAttrAccount as String] = user
        add[kSecValueData as String] = Data(password.utf8)
        add[kSecAttrLabel as String] = "UCLA_WIFI login"
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let statusLine = NSMenuItem(title: "Starting…", action: nil, keyEquivalent: "")
    private let lastCheckLine = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    private let loginItemToggle = NSMenuItem(title: "Open at Login", action: #selector(toggleLoginItem), keyEquivalent: "")
    private let monitor = NWPathMonitor()
    private var timer: Timer?
    private var running = false
    private var loginCount = 0
    private var lastCode: Int32?
    // After two rejected logins in a row, stop auto-retrying for a while so a
    // wrong password can't get the account locked. "Log In Now" ignores this.
    private var failStreak = 0
    private var pausedUntil = Date.distantPast
    // Read once and kept. Every Keychain read leaks a little memory inside
    // Security.framework, and reading it every 5 s grew the app to several GB.
    // Re-read after a rejected login in case the password was fixed in Keychain Access.
    private var creds: (user: String, password: String)?

    func applicationDidFinishLaunching(_ note: Notification) {
        setIcon("wifi", tint: nil)
        buildMenu()

        creds = Keychain.load()
        if creds == nil {
            guard askForCredentials(firstRun: true) else { NSApp.terminate(nil); return }
            if SMAppService.mainApp.status != .enabled { try? SMAppService.mainApp.register() }
            refreshLoginToggle()
        }

        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.check() }
        monitor.pathUpdateHandler = { [weak self] path in
            guard path.status == .satisfied else { return }
            // give DHCP / the portal a moment after a network change
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { self?.check() }
        }
        monitor.start(queue: .global())
        check()
    }

    private func buildMenu() {
        let menu = NSMenu()
        statusLine.isEnabled = false
        lastCheckLine.isEnabled = false
        menu.addItem(statusLine)
        menu.addItem(lastCheckLine)
        menu.addItem(.separator())
        menu.addItem(withTitle: "Log In Now", action: #selector(checkNow), keyEquivalent: "l").target = self
        menu.addItem(withTitle: "Change Credentials…", action: #selector(changeCredentials), keyEquivalent: "").target = self
        menu.addItem(withTitle: "Open Log", action: #selector(openLog), keyEquivalent: "").target = self
        menu.addItem(.separator())
        loginItemToggle.target = self
        menu.addItem(loginItemToggle)
        menu.addItem(withTitle: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        statusItem.menu = menu
        refreshLoginToggle()
    }

    // The white UCLA logo is the icon in every state. A tint marks problems and a
    // faded logo means offline, standing in for the old per-state WiFi symbols.
    private lazy var logo: NSImage? = {
        let img = Bundle.main.image(forResource: "menubar")
        img?.isTemplate = true
        img?.accessibilityDescription = "UCLA WiFi"
        return img
    }()

    private func setIcon(_ symbol: String, tint: NSColor?) {
        guard let button = statusItem.button else { return }
        guard let logo else {
            let img = NSImage(systemSymbolName: symbol, accessibilityDescription: "UCLA WiFi")
            img?.isTemplate = tint == nil
            button.image = img
            button.contentTintColor = tint
            return
        }
        button.image = logo
        button.contentTintColor = tint
        button.alphaValue = symbol == "wifi.slash" ? 0.45 : 1
    }

    // MARK: Checking

    @objc private func checkNow() { check(manual: true) }

    private func check(manual: Bool = false) {
        DispatchQueue.main.async { [self] in
            if creds == nil { creds = Keychain.load() }
            guard !running, manual || Date() >= pausedUntil, let creds else { return }
            running = true
            DispatchQueue.global().async { [self] in
                let code = runScript(user: creds.user, password: creds.password)
                DispatchQueue.main.async { [self] in
                    running = false
                    apply(code)
                }
            }
        }
    }

    private func runScript(user: String, password: String) -> Int32 {
        PortalLogin(user: user, password: password).run().rawValue
    }

    private func apply(_ code: Int32) {
        let time = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        lastCheckLine.title = "Last check: \(time)"
        if code != 11 { failStreak = 0 }
        if code != lastCode {
            lastCode = code
            let names: [Int32: String] = [0: "online", 10: "logged back in", 11: "login failed", 12: "offline"]
            appendLog("status: \(names[code] ?? "error \(code)")")
        }
        switch code {
        case 0:
            statusLine.title = "Connected"
            setIcon("wifi", tint: nil)
        case 10:
            loginCount += 1
            statusLine.title = "Logged back in (\(loginCount)× this session)"
            setIcon("wifi", tint: nil)
            showConnectedPopover()
            closeCaptivePopup()
        case 11:
            creds = Keychain.load()
            failStreak += 1
            if failStreak >= 2 {
                pausedUntil = Date().addingTimeInterval(600)
                appendLog("2 rejected logins in a row, pausing auto-login for 10 minutes")
            }
            statusLine.title = "Login failed, see log"
            setIcon("wifi.exclamationmark", tint: .systemRed)
        case 12:
            statusLine.title = "Offline"
            setIcon("wifi.slash", tint: nil)
        default:
            statusLine.title = "Error (\(code)), see log"
            setIcon("wifi.exclamationmark", tint: .systemOrange)
        }
    }

    // MARK: After a login

    // Shows a bubble under the menu bar icon that closes itself after a few seconds.
    private func showConnectedPopover() {
        guard let button = statusItem.button else { return }
        let label = NSTextField(labelWithString: "You're now automatically connected to UCLA WiFi!")
        label.font = .systemFont(ofSize: 13, weight: .medium)
        let icon = NSImageView(image: NSImage(systemSymbolName: "checkmark.circle.fill", accessibilityDescription: nil) ?? NSImage())
        icon.contentTintColor = .systemGreen
        icon.symbolConfiguration = .init(pointSize: 18, weight: .regular)
        let row = NSStackView(views: [icon, label])
        row.spacing = 8
        row.edgeInsets = NSEdgeInsets(top: 12, left: 14, bottom: 12, right: 14)
        let vc = NSViewController()
        vc.view = row
        let popover = NSPopover()
        popover.contentViewController = vc
        popover.behavior = .applicationDefined
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { popover.close() }
    }

    // macOS's sign-in popup stays open on its "Success" page after we log in.
    // It needs a moment to notice we're online, so give it a few seconds, then
    // keep closing it for a while in case it only opens late.
    private func closeCaptivePopup() {
        for delay in stride(from: 3.0, through: 20.0, by: 1.0) {
            DispatchQueue.main.asyncAfter(deadline: .now() + delay) {
                for app in NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.CaptiveNetworkAssistant") {
                    if app.terminate() || app.forceTerminate() {
                        appendLog("closed the sign-in popup")
                    }
                }
            }
        }
    }

    // MARK: Credentials

    @objc private func changeCredentials() {
        if askForCredentials(firstRun: false) { check() }
    }

    private func askForCredentials(firstRun: Bool) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = firstRun ? "Welcome to UCLA WiFi Login" : "Update Credentials"
        alert.informativeText = "Enter your UCLA Logon ID. It's stored in your macOS Keychain and used to sign back in to UCLA_WIFI whenever the portal kicks you out."
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: firstRun ? "Quit" : "Cancel")

        let user = NSTextField(frame: NSRect(x: 0, y: 30, width: 260, height: 24))
        user.placeholderString = "UCLA Logon ID"
        user.stringValue = creds?.user ?? ""
        let pass = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        pass.placeholderString = "Password"
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 260, height: 54))
        box.addSubview(user)
        box.addSubview(pass)
        alert.accessoryView = box
        alert.window.initialFirstResponder = user.stringValue.isEmpty ? user : pass

        while true {
            guard alert.runModal() == .alertFirstButtonReturn else { return false }
            let u = user.stringValue.trimmingCharacters(in: .whitespaces)
            if !u.isEmpty, !pass.stringValue.isEmpty, Keychain.save(user: u, password: pass.stringValue) {
                creds = (u, pass.stringValue)
                return true
            }
            alert.informativeText = "Both fields are required."
        }
    }

    // MARK: Misc

    @objc private func openLog() {
        ensureLog()
        NSWorkspace.shared.open(logURL)
    }

    @objc private func toggleLoginItem() {
        let svc = SMAppService.mainApp
        if svc.status == .enabled { try? svc.unregister() } else { try? svc.register() }
        refreshLoginToggle()
    }

    private func refreshLoginToggle() {
        loginItemToggle.state = SMAppService.mainApp.status == .enabled ? .on : .off
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()

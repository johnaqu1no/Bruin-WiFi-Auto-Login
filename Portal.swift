import Darwin
import Foundation
import Security

// Signs in to the UCLA_WIFI captive portal. Only ever sends the password to a
// *.ucla.edu host, over HTTPS whenever the portal answers on it.
//
// While macOS thinks the WiFi is stuck behind a portal it keeps it from normal
// apps: system DNS fails and only its own popup gets through. Scoped mode does
// what the popup does instead: it asks the WiFi's own DNS servers and pins every
// socket to the WiFi device. That's why this talks raw sockets and not URLSession,
// which has no way to do either.

struct PortalError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

struct HTTPResponse {
    var status: Int
    var url: URL
    var headers: [String: String]
    var setCookies: [String]
    var body: String
}

// Results read by the menu bar app.
enum PortalResult: Int32 {
    case online = 0, loggedIn = 10, loginFailed = 11, offline = 12
}

let portalDump = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Logs/ucla-wifi-portal.html").path

final class PortalLogin {
    static let probe = URL(string: "http://captive.apple.com/hotspot-detect.html")!
    // Second probe, in case the portal lets Apple's page through but nothing else.
    static let probe2 = URL(string: "http://detectportal.firefox.com/success.txt")!
    // UCLA's portal. Its name only resolves while you're captive.
    static let knownPortals = ["https://netaccess.noc.ucla.edu/", "http://netaccess.noc.ucla.edu/"]
    static let userAgent = "Mozilla/5.0 (Macintosh) ucla-wifi-autologin"

    struct Scope {
        let device: String
        let index: UInt32
        let dns: [String]
    }

    private let user: String
    private let password: String
    var scope: Scope?
    private var cookies: [(domain: String, name: String, value: String)] = []
    private var portalNotes: [String] = []

    init(user: String, password: String) {
        self.user = user
        self.password = password
    }

    func run() -> PortalResult {
        let portal: (URL, String)?
        do {
            portal = try findPortal()
        } catch {
            let note = portalNotes.isEmpty ? "" : " | portal: " + portalNotes.joined(separator: "; ")
            appendLog("probe failed: \(error)\(note)")
            return .offline
        }
        guard let (url, page) = portal else { return .online }
        appendLog("captive portal detected: \(url.absoluteString)")
        try? "<!-- \(url.absoluteString) -->\n\(page)".write(toFile: portalDump, atomically: true, encoding: .utf8)
        do {
            return try login(portalURL: url, page: page) ? .loggedIn : .loginFailed
        } catch {
            appendLog("login error: \(error)")
            return .loginFailed
        }
    }

    // MARK: Finding the portal

    func findPortal() throws -> (URL, String)? {
        do {
            return try findPortalOnce()
        } catch {
            guard scope == nil, let info = Self.wifiInfo() else { throw error }
            scope = info
            appendLog("normal probe failed (\(error)); retrying straight through \(info.device) with DNS \(info.dns)")
            return try findPortalOnce()
        }
    }

    private func findPortalOnce() throws -> (URL, String)? {
        let first: HTTPResponse
        do {
            first = try fetch(Self.probe, follow: false)
        } catch {
            // The portal can block DNS for everything except itself.
            if let hit = tryKnownPortals() { return hit }
            throw error
        }
        if !(first.status == 200 && first.body.contains("<TITLE>Success</TITLE>")) {
            return try chase(first)
        }
        let second: HTTPResponse
        do {
            second = try fetch(Self.probe2, follow: false)
        } catch {
            return tryKnownPortals()
        }
        if second.status == 200 && second.body.trimmingCharacters(in: .whitespacesAndNewlines) == "success" {
            return nil
        }
        appendLog("Apple's probe passed but the second one didn't")
        return try chase(second)
    }

    private func tryKnownPortals() -> (URL, String)? {
        for u in Self.knownPortals {
            do {
                let r = try fetch(URL(string: u)!)
                if Self.hasForm(r.body) {
                    appendLog("reached \(u) directly (HTTP \(r.status))")
                    return (r.url, r.body)
                }
                portalNotes.append("\(u) HTTP \(r.status) without a form")
            } catch {
                portalNotes.append("\(u) \(error)")
            }
        }
        return nil
    }

    // Follows a captive redirect to the page holding the login form.
    private func chase(_ r: HTTPResponse) throws -> (URL, String) {
        appendLog("probe got HTTP \(r.status), Location=\(r.headers["location"] ?? "None")")
        try? r.body.write(toFile: portalDump.replacingOccurrences(of: ".html", with: "-probe.html"), atomically: true, encoding: .utf8)
        guard let loc = Self.redirect(of: r), var next = URL(string: loc, relativeTo: r.url)?.absoluteURL else {
            return (r.url, r.body)
        }
        var page = r
        for _ in 0..<4 {
            page = try fetch(next)
            if Self.hasForm(page.body) { break }
            guard let m = Self.firstMatch(#"http-equiv=["']?refresh["']?[^>]*url=([^"'>\s]+)"#, in: page.body, caseInsensitive: true)
                    ?? Self.firstMatch(#"location(?:\.href)?\s*=\s*["']([^"']+)"#, in: page.body),
                  let u = URL(string: Self.unescape(m), relativeTo: page.url)?.absoluteURL else { break }
            next = u
        }
        return (page.url, page.body)
    }

    static func hasForm(_ body: String) -> Bool {
        let b = body.lowercased().replacingOccurrences(of: "'", with: "\"")
        return b.contains("type=\"password\"") || b.contains("<form")
    }

    static func redirect(of r: HTTPResponse) -> String? {
        if [301, 302, 303, 307, 308].contains(r.status), let loc = r.headers["location"] { return loc }
        let m = firstMatch(#"url=([^"'>\s]+)"#, in: r.body, caseInsensitive: true)
            ?? firstMatch(#"location(?:\.href)?\s*=\s*["']([^"']+)"#, in: r.body)
        return m.map(unescape)
    }

    // MARK: Logging in

    private func login(portalURL: URL, page: String) throws -> Bool {
        let host = portalURL.host ?? ""
        guard let form = Self.forms(in: page).first(where: { $0.inputs.contains { ($0["type"] ?? "").lowercased() == "password" } }) else {
            appendLog("portal at \(portalURL.absoluteString) but no password form found; first 500 chars:\n\(page.prefix(500))")
            return false
        }
        let formAction = URL(string: form.action.isEmpty ? portalURL.absoluteString : form.action, relativeTo: portalURL)?.absoluteURL ?? portalURL
        // The password goes where the form sends it, so that's the host that has to be UCLA's.
        guard Self.isUCLA(formAction.host ?? "") else {
            appendLog("refusing to send credentials: the login form on \(host) posts to \(formAction.host ?? "nowhere"), not ucla.edu")
            return false
        }
        let action = Self.preferHTTPS(formAction, reachable: canReachHTTPS)
        if action.scheme?.lowercased() != "https" {
            appendLog("warning: \(formAction.host ?? "") has no HTTPS, so the password goes unencrypted like it would from the macOS popup")
        }

        var fields: [(String, String)] = []
        func set(_ name: String, _ value: String) {
            if let i = fields.firstIndex(where: { $0.0 == name }) { fields[i].1 = value } else { fields.append((name, value)) }
        }
        for input in form.inputs {
            guard let name = input["name"] else { continue }
            let type = (input["type"] ?? "text").lowercased()
            if ["submit", "button", "image", "reset"].contains(type) { continue }
            if ["checkbox", "radio"].contains(type) && input["checked"] == nil { continue }
            set(name, input["value"] ?? "")
        }
        for input in form.inputs {
            guard let name = input["name"] else { continue }
            let type = (input["type"] ?? "text").lowercased()
            if type == "password" {
                set(name, password)
            } else if ["text", "email"].contains(type), Self.firstMatch("(user|login|uid|name|id)", in: name, caseInsensitive: true) != nil {
                set(name, user)
            }
        }
        // Cisco WLC sets this from JavaScript on submit.
        if fields.contains(where: { $0.0 == "buttonClicked" }) { set("buttonClicked", "4") }

        let encoded = fields.map { Self.formEncode($0.0) + "=" + Self.formEncode($0.1) }.joined(separator: "&")
        func submit(_ to: URL) throws -> HTTPResponse {
            if form.method == "post" { return try fetch(to, body: Data(encoded.utf8), secret: true) }
            let sep = to.absoluteString.contains("?") ? "&" : "?"
            return try fetch(URL(string: to.absoluteString + sep + encoded) ?? to, secret: true)
        }
        var reply: HTTPResponse
        var sentTo = action
        do {
            reply = try submit(action)
            if action != formAction, reply.status >= 400 { throw PortalError("HTTP \(reply.status)") }
        } catch where action != formAction {
            // HTTPS answered the probe but not the login, so fall back to the
            // address the form gave, which is what the macOS popup would use.
            appendLog("HTTPS login to \(action.host ?? "") failed (\(error)), retrying over HTTP")
            sentTo = formAction
            reply = try submit(formAction)
        }
        appendLog("submitted login to \(sentTo.absoluteString) -> HTTP \(reply.status)")
        Thread.sleep(forTimeInterval: 2)

        if try findPortal() == nil {
            appendLog("login OK")
            return true
        }
        let why = Self.firstMatch(#"id="failreason"[^>]*>([\s\S]*?)</span>"#, in: reply.body)
            .map { Self.replace(#"<[^>]+>|\s+"#, in: $0, with: " ").trimmingCharacters(in: .whitespaces) } ?? ""
        appendLog("still captive after login (HTTP \(reply.status)); portal says: \(why.isEmpty ? "(nothing)" : why)")
        let names = fields.map(\.0).sorted()
        try? "<!-- \(action.absoluteString) fields: \(names) -->\n\(reply.body)"
            .write(toFile: portalDump.replacingOccurrences(of: ".html", with: "-reply.html"), atomically: true, encoding: .utf8)
        return false
    }

    // Swaps http for https when the same host answers on 443, so a portal that
    // links its form over plain HTTP still gets the password encrypted.
    static func preferHTTPS(_ url: URL, reachable: (URL) -> Bool) -> URL {
        guard url.scheme?.lowercased() == "http", var parts = URLComponents(url: url, resolvingAgainstBaseURL: true) else { return url }
        parts.scheme = "https"
        if parts.port == 80 { parts.port = nil }
        guard let secure = parts.url, reachable(secure) else { return url }
        return secure
    }

    // Only counts when the HTTPS address actually serves something, so a dead or
    // different site on 443 can't take the login away from a working HTTP one.
    private func canReachHTTPS(_ url: URL) -> Bool {
        guard let r = try? request(url, body: nil) else { return false }
        return r.status < 400
    }

    // Where a redirect may take a request that carries the password: the same
    // UCLA host, never from HTTPS down to HTTP.
    static func mayCarrySecret(from: URL, to: URL) -> Bool {
        guard isUCLA(to.host ?? ""), to.host?.lowercased() == from.host?.lowercased() else { return false }
        return !(from.scheme?.lowercased() == "https" && to.scheme?.lowercased() != "https")
    }

    static func isUCLA(_ host: String) -> Bool {
        let h = host.lowercased()
        return h == "ucla.edu" || h.hasSuffix(".ucla.edu")
    }

    struct Form {
        var action: String
        var method: String
        var inputs: [[String: String]]
    }

    static func forms(in page: String) -> [Form] {
        let ns = page as NSString
        guard let formRe = try? NSRegularExpression(pattern: #"<form\b([^>]*)>([\s\S]*?)(?=</form>|<form\b|$)"#, options: .caseInsensitive),
              let inputRe = try? NSRegularExpression(pattern: #"<input\b([^>]*)>"#, options: .caseInsensitive) else { return [] }
        return formRe.matches(in: page, range: NSRange(location: 0, length: ns.length)).map { m in
            let attrs = attributes(ns.substring(with: m.range(at: 1)))
            let inner = ns.substring(with: m.range(at: 2))
            let inputs = inputRe.matches(in: inner, range: NSRange(location: 0, length: (inner as NSString).length))
                .map { attributes((inner as NSString).substring(with: $0.range(at: 1))) }
            return Form(action: attrs["action"] ?? "", method: (attrs["method"] ?? "get").lowercased(), inputs: inputs)
        }
    }

    // Tag attributes, lowercased names, unescaped values. A bare attribute maps to "".
    static func attributes(_ s: String) -> [String: String] {
        guard let re = try? NSRegularExpression(pattern: #"([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s>]+))?"#) else { return [:] }
        let ns = s as NSString
        var out: [String: String] = [:]
        for m in re.matches(in: s, range: NSRange(location: 0, length: ns.length)) {
            let name = ns.substring(with: m.range(at: 1)).lowercased()
            guard out[name] == nil else { continue }
            var value = ""
            if m.range(at: 2).location != NSNotFound {
                value = ns.substring(with: m.range(at: 2))
                if let f = value.first, f == "\"" || f == "'" { value = String(value.dropFirst().dropLast()) }
            }
            out[name] = unescape(value)
        }
        return out
    }

    // MARK: Text helpers

    static func firstMatch(_ pattern: String, in s: String, caseInsensitive: Bool = false) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: caseInsensitive ? .caseInsensitive : []),
              let m = re.firstMatch(in: s, range: NSRange(location: 0, length: (s as NSString).length)) else { return nil }
        let r = m.numberOfRanges > 1 ? m.range(at: 1) : m.range
        return r.location == NSNotFound ? nil : (s as NSString).substring(with: r)
    }

    static func replace(_ pattern: String, in s: String, with t: String) -> String {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return s }
        return re.stringByReplacingMatches(in: s, range: NSRange(location: 0, length: (s as NSString).length), withTemplate: t)
    }

    static func unescape(_ s: String) -> String {
        guard s.contains("&") else { return s }
        var out = s
        let named = ["&quot;": "\"", "&#39;": "'", "&apos;": "'", "&lt;": "<", "&gt;": ">"]
        for (k, v) in named { out = out.replacingOccurrences(of: k, with: v) }
        if let re = try? NSRegularExpression(pattern: "&#(x?)([0-9a-fA-F]+);") {
            let ns = out as NSString
            var result = ""
            var last = 0
            for m in re.matches(in: out, range: NSRange(location: 0, length: ns.length)) {
                result += ns.substring(with: NSRange(location: last, length: m.range.location - last))
                let hex = ns.substring(with: m.range(at: 1)) == "x"
                let code = UInt32(ns.substring(with: m.range(at: 2)), radix: hex ? 16 : 10)
                result += code.flatMap(Unicode.Scalar.init).map { String(Character($0)) } ?? ns.substring(with: m.range)
                last = m.range.location + m.range.length
            }
            out = result + ns.substring(from: last)
        }
        return out.replacingOccurrences(of: "&amp;", with: "&")
    }

    // Same as a browser form post: spaces become +, everything else unsafe is %XX.
    static func formEncode(_ s: String) -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~ ")
        return (s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s).replacingOccurrences(of: " ", with: "+")
    }

    // MARK: WiFi details

    static func wifiInfo() -> Scope? {
        let ports = shell("/usr/sbin/networksetup", ["-listallhardwareports"])
        let device = firstMatch(#"Hardware Port: Wi-Fi\s*\nDevice: (\S+)"#, in: ports) ?? "en0"
        let index = if_nametoindex(device)
        guard index != 0 else { return nil }
        let packet = shell("/usr/sbin/ipconfig", ["getpacket", device])
        let dns = firstMatch(#"domain_name_server \(ip_mult\): \{([^}]*)\}"#, in: packet)?
            .split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } ?? []
        return Scope(device: device, index: index, dns: dns)
    }

    private static func shell(_ path: String, _ args: [String]) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return "" }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: HTTP

    // GET, or POST when there's a body. Follows up to 5 redirects unless told not to.
    // `secret` marks a request carrying the password (in the body or the URL), so
    // redirects can't hand it to another host or drop it to plain HTTP.
    func fetch(_ url: URL, body: Data? = nil, follow: Bool = true, secret: Bool = false) throws -> HTTPResponse {
        var url = url
        var body = body
        var secret = secret
        for _ in 0...5 {
            let r = try request(url, body: body)
            guard follow, [301, 302, 303, 307, 308].contains(r.status), let loc = r.headers["location"],
                  let next = URL(string: loc, relativeTo: url)?.absoluteURL else { return r }
            let keepsBody = r.status == 307 || r.status == 308
            if secret {
                // A GET login carries the password in its URL; the redirect target drops it.
                let carries = keepsBody && body != nil
                if carries && !Self.mayCarrySecret(from: url, to: next) {
                    appendLog("not following redirect to \(next.host ?? "?") with the password")
                    return r
                }
                if !carries { secret = false }
            }
            if !keepsBody { body = nil }
            url = next
        }
        throw PortalError("too many redirects from \(url.absoluteString)")
    }

    private func request(_ url: URL, body: Data?) throws -> HTTPResponse {
        guard let host = url.host, let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            throw PortalError("bad URL \(url.absoluteString)")
        }
        let secure = scheme == "https"
        let port = UInt16(url.port ?? (secure ? 443 : 80))
        var path = url.path.isEmpty ? "/" : url.path
        if let q = url.query { path += "?" + q }
        let hostHeader = url.port.map { "\(host):\($0)" } ?? host

        var head = "\(body == nil ? "GET" : "POST") \(path) HTTP/1.1\r\nHost: \(hostHeader)\r\n"
        head += "User-Agent: \(Self.userAgent)\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
        let jar = cookies.filter { host == $0.domain || host.hasSuffix("." + $0.domain) }
        if !jar.isEmpty { head += "Cookie: " + jar.map { "\($0.name)=\($0.value)" }.joined(separator: "; ") + "\r\n" }
        if let body {
            head += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: \(body.count)\r\n"
        }
        var out = Data((head + "\r\n").utf8)
        if let body { out.append(body) }

        let conn = try Connection(host: host, port: port, tls: secure, resolve: resolve, boundTo: scope?.index)
        defer { conn.close() }
        try conn.write(out)
        let raw = try conn.readResponse()
        var r = try Self.parse(raw, url: url)
        for c in r.setCookies { storeCookie(c, host: host) }
        r.setCookies = []
        return r
    }

    private func storeCookie(_ header: String, host: String) {
        let parts = header.split(separator: ";").map { $0.trimmingCharacters(in: .whitespaces) }
        guard let first = parts.first, let eq = first.firstIndex(of: "=") else { return }
        let name = String(first[..<eq])
        let value = String(first[first.index(after: eq)...])
        var domain = host
        for p in parts.dropFirst() where p.lowercased().hasPrefix("domain=") {
            domain = String(p.dropFirst(7)).trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
        }
        cookies.removeAll { $0.domain == domain && $0.name == name }
        cookies.append((domain, name, value))
    }

    static func parse(_ raw: Data, url: URL) throws -> HTTPResponse {
        guard let split = raw.range(of: Data("\r\n\r\n".utf8)) else { throw PortalError("no HTTP reply from \(url.host ?? "")") }
        let headLines = String(decoding: raw[..<split.lowerBound], as: UTF8.self).components(separatedBy: "\r\n")
        let statusParts = headLines.first?.split(separator: " ") ?? []
        guard statusParts.count >= 2, let status = Int(statusParts[1]) else { throw PortalError("bad HTTP reply from \(url.host ?? "")") }
        var headers: [String: String] = [:]
        var setCookies: [String] = []
        for line in headLines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].lowercased()
            let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if k == "set-cookie" { setCookies.append(v) } else { headers[k] = v }
        }
        var body = Data(raw[split.upperBound...])
        if headers["transfer-encoding"]?.lowercased().contains("chunked") == true { body = dechunk(body) }
        return HTTPResponse(status: status, url: url, headers: headers, setCookies: setCookies, body: String(decoding: body, as: UTF8.self))
    }

    static func dechunk(_ data: Data) -> Data {
        var out = Data()
        var i = data.startIndex
        while let lineEnd = data[i...].range(of: Data("\r\n".utf8)) {
            let sizeText = String(decoding: data[i..<lineEnd.lowerBound], as: UTF8.self).split(separator: ";").first ?? ""
            guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces), radix: 16), size > 0 else { break }
            let start = lineEnd.upperBound
            let end = min(data.endIndex, start + size)
            out.append(data[start..<end])
            i = min(data.endIndex, end + 2)
        }
        return out
    }

    // MARK: DNS

    private func resolve(_ host: String) throws -> String {
        if host.allSatisfy({ $0.isNumber || $0 == "." }) { return host }
        guard let scope else { return try Self.systemResolve(host) }
        for server in scope.dns {
            if let ip = try? Self.dnsQuery(host, server: server, boundTo: scope.index) { return ip }
        }
        throw PortalError("WiFi DNS (\(scope.dns.isEmpty ? "none" : scope.dns.joined(separator: ", "))) couldn't find \(host)")
    }

    static func systemResolve(_ host: String) throws -> String {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(host, nil, &hints, &res)
        guard rc == 0, let first = res else { throw PortalError(String(cString: gai_strerror(rc))) }
        defer { freeaddrinfo(res) }
        return first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { ipString($0.pointee.sin_addr) }
    }

    static func ipString(_ addr: in_addr) -> String {
        var a = addr
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN))
        return String(cString: buf)
    }

    // Plain A-record lookup sent straight to one of the WiFi's DNS servers.
    static func dnsQuery(_ host: String, server: String, boundTo index: UInt32) throws -> String {
        let id = UInt16.random(in: 0...UInt16.max)
        var q: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in host.split(separator: ".") {
            q.append(UInt8(label.utf8.count))
            q += Array(label.utf8)
        }
        q += [0, 0, 1, 0, 1]

        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw PortalError("socket failed") }
        defer { Darwin.close(fd) }
        var idx = index
        setsockopt(fd, IPPROTO_IP, ipBoundIf, &idx, socklen_t(MemoryLayout<UInt32>.size))
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = try makeAddress(server, port: 53)
        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { sendto(fd, q, q.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard sent == q.count else { throw PortalError("DNS send failed") }
        var r = [UInt8](repeating: 0, count: 1500)
        let n = recv(fd, &r, r.count, 0)
        guard n > 12, r[0] == q[0], r[1] == q[1] else { throw PortalError("no DNS answer") }

        func u16(_ i: Int) -> Int { Int(r[i]) << 8 | Int(r[i + 1]) }
        let answers = u16(6)
        var i = 12
        while i < n, r[i] != 0 { i += Int(r[i]) + 1 }
        i += 5
        for _ in 0..<answers {
            guard i < n else { break }
            if r[i] & 0xC0 == 0xC0 {
                i += 2
            } else {
                while i < n, r[i] != 0 { i += Int(r[i]) + 1 }
                i += 1
            }
            guard i + 10 <= n else { break }
            let type = u16(i)
            let len = u16(i + 8)
            i += 10
            if type == 1 && len == 4 && i + 4 <= n { return "\(r[i]).\(r[i + 1]).\(r[i + 2]).\(r[i + 3])" }
            i += len
        }
        throw PortalError("no A record")
    }
}

// IP_BOUND_IF from <netinet/in.h>, which Swift doesn't import.
let ipBoundIf: Int32 = 25

func makeAddress(_ ip: String, port: UInt16) throws -> sockaddr_in {
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { throw PortalError("bad address \(ip)") }
    return addr
}

// One TCP connection, optionally pinned to a network device and wrapped in TLS.
// TLS uses Secure Transport because it's the only built-in TLS that runs on a
// socket we opened and bound ourselves.
final class Connection {
    private let fd: Int32
    private var tls: SSLContext?
    private static let timeout: Int = 10

    init(host: String, port: UInt16, tls useTLS: Bool, resolve: (String) throws -> String, boundTo index: UInt32?) throws {
        let ip = try resolve(host)
        fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw PortalError("socket failed") }
        do {
            if var idx = index {
                setsockopt(fd, IPPROTO_IP, ipBoundIf, &idx, socklen_t(MemoryLayout<UInt32>.size))
            }
            var tv = timeval(tv_sec: Self.timeout, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var one: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            try connectWithTimeout(ip: ip, port: port, host: host)
            if useTLS { try startTLS(host: host) }
        } catch {
            Darwin.close(fd)
            throw error
        }
    }

    private func connectWithTimeout(ip: String, port: UInt16, host: String) throws {
        var addr = try makeAddress(ip, port: port)
        let flags = fcntl(fd, F_GETFL)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if rc != 0 {
            guard errno == EINPROGRESS else { throw PortalError("\(host): \(String(cString: strerror(errno)))") }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, Int32(Self.timeout * 1000)) == 1 else { throw PortalError("\(host): connection timed out") }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
            guard err == 0 else { throw PortalError("\(host): \(String(cString: strerror(err)))") }
        }
        _ = fcntl(fd, F_SETFL, flags)
    }

    private func startTLS(host: String) throws {
        guard let ctx = SSLCreateContext(nil, .clientSide, .streamType) else { throw PortalError("TLS setup failed") }
        tls = ctx
        SSLSetIOFuncs(ctx, { conn, data, len in
            let fd = Int32(Int(bitPattern: conn))
            let want = len.pointee
            var got = 0
            while got < want {
                let n = Darwin.read(fd, data + got, want - got)
                if n > 0 { got += n; continue }
                len.pointee = got
                return n == 0 ? errSSLClosedGraceful : errSSLClosedAbort
            }
            len.pointee = got
            return noErr
        }, { conn, data, len in
            let fd = Int32(Int(bitPattern: conn))
            let want = len.pointee
            var sent = 0
            while sent < want {
                let n = Darwin.write(fd, data + sent, want - sent)
                if n > 0 { sent += n; continue }
                len.pointee = sent
                return errSSLClosedAbort
            }
            len.pointee = sent
            return noErr
        })
        SSLSetConnection(ctx, UnsafeRawPointer(bitPattern: Int(fd)))
        SSLSetPeerDomainName(ctx, host, host.utf8.count)
        var status: OSStatus
        repeat { status = SSLHandshake(ctx) } while status == errSSLWouldBlock
        guard status == noErr else { throw PortalError("\(host): TLS handshake failed (\(status))") }
    }

    func write(_ data: Data) throws {
        try data.withUnsafeBytes { (buf: UnsafeRawBufferPointer) in
            guard let base = buf.baseAddress else { return }
            if let tls {
                var done = 0
                guard SSLWrite(tls, base, buf.count, &done) == noErr, done == buf.count else { throw PortalError("send failed") }
            } else {
                var sent = 0
                while sent < buf.count {
                    let n = Darwin.write(fd, base + sent, buf.count - sent)
                    guard n > 0 else { throw PortalError("send failed") }
                    sent += n
                }
            }
        }
    }

    // Reads until the server closes, or until the body is complete so a server
    // that ignores "Connection: close" doesn't cost us the full timeout.
    func readResponse() throws -> Data {
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 16384)
        while !Self.complete(out) {
            var n = 0
            if let tls {
                let status = SSLRead(tls, &buf, buf.count, &n)
                if n > 0 { out.append(buf, count: n) }
                if status == errSSLClosedGraceful || status == errSSLClosedNoNotify { break }
                if status == errSSLClosedAbort && !out.isEmpty { break }
                guard status == noErr || status == errSSLWouldBlock else { throw PortalError("TLS read failed (\(status))") }
            } else {
                n = Darwin.read(fd, &buf, buf.count)
                if n == 0 { break }
                if n < 0 {
                    if !out.isEmpty { break }
                    throw PortalError("read failed: \(String(cString: strerror(errno)))")
                }
                out.append(buf, count: n)
            }
        }
        return out
    }

    private static func complete(_ d: Data) -> Bool {
        guard let split = d.range(of: Data("\r\n\r\n".utf8)) else { return false }
        let head = String(decoding: d[..<split.lowerBound], as: UTF8.self).lowercased()
        let bodyCount = d.count - (split.upperBound - d.startIndex)
        if let len = PortalLogin.firstMatch(#"\ncontent-length:\s*(\d+)"#, in: head).flatMap({ Int($0) }) { return bodyCount >= len }
        if head.contains("transfer-encoding: chunked") { return d.suffix(5) == Data("0\r\n\r\n".utf8) }
        return false
    }

    func close() {
        if let tls { SSLClose(tls) }
        Darwin.close(fd)
    }
}

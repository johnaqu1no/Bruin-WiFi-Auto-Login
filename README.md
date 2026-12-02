# UCLA WiFi Login

A Mac menu bar app that signs you back in to UCLA_WIFI on its own, so you never have to fill in the login popup again.

Not affiliated with or endorsed by UCLA.

## The problem

UCLA_WIFI keeps dropping your Mac back to its login page (the captive portal). Every time, macOS opens a little browser window and you have to type your UCLA Logon ID and password again.

You can't fix that with a simple script either. While the portal is up, macOS keeps the WiFi to itself: every app except that popup gets DNS errors, so a script can't even find the login page, let alone submit it.

## The solution

UCLA WiFi Login sits in your menu bar and checks the connection every 5 seconds and whenever the network changes. When it finds the portal it:

1. Reaches the login page the same way the macOS popup does, by talking to the WiFi directly and asking the network's own DNS servers.
2. Signs in with the Logon ID saved in your Mac's Keychain. Your password only ever goes to `*.ucla.edu`.
3. Closes the macOS popup and shows a "connected" bubble under the menu bar icon.

If UCLA rejects the login twice in a row it stops for 10 minutes, so a wrong password can't get your account locked.

It reads your login from the Keychain once and keeps it in memory. Up to v1.0.0 it read the Keychain on every check, and macOS leaks a little memory on each read, so after a couple of weeks the app could be using several GB. Now it only reads it again after you change your login or UCLA rejects one.

## Install

1. Download `UCLA-WiFi-Login.dmg` from the [latest release](https://github.com/johnaqu1no/UCLA-Auto-Login/releases/latest).
2. Open it and drag **UCLA WiFi Login** onto the Applications folder.
3. Open UCLA WiFi Login from Applications and enter your UCLA Logon ID and password.

It opens on its own when you log in to your Mac. Use the menu bar icon to sign in by hand, change your login, open the log or turn off "Open at Login".

The log lives at `~/Library/Logs/ucla-wifi-login.log` if something goes wrong.

## Building it yourself

You need Xcode or the Command Line Tools.

```sh
./build.sh
```

That writes `build/UCLA WiFi Login.app` and `build/UCLA-WiFi-Login.dmg`. It signs with your Developer ID if you have one and notarizes when a `ucla-notary` notarytool profile is saved. Set `NOTARIZE=0` to skip notarizing.

## License

MIT, see [LICENSE](LICENSE).

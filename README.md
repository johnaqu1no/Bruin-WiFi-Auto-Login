# Bruin WiFi Auto-Login

A Mac menu bar app that signs you back in to UCLA_WIFI on its own, so you never have to fill in the login popup again.

Bruin WiFi Auto-Login is an independent student project. It is not affiliated with, endorsed by or supported by UCLA. "UCLA" and "UCLA_WIFI" only name the network it works with. Until v1.0.2 it was called UCLA WiFi Login.

## The problem

UCLA_WIFI keeps dropping your Mac back to its login page (the captive portal). Every time, macOS opens a little browser window and you have to type your UCLA Logon ID and password again.

You can't fix that with a simple script either. While the portal is up, macOS keeps the WiFi to itself: every app except that popup gets DNS errors, so a script can't even find the login page, let alone submit it.

## The solution

Bruin WiFi Auto-Login sits in your menu bar and checks the connection every 5 seconds and whenever the network changes. The checks go to Apple's and Firefox's connectivity pages, not to UCLA. When it finds the portal it:

1. Reaches the login page the same way the macOS popup does, by talking to the WiFi directly and asking the network's own DNS servers.
2. Signs in with the Logon ID saved in your Mac's Keychain, filling in the same form you would. That includes the portal's terms checkbox, so you're accepting the network's terms each time it signs you in, just like clicking through the popup.
3. Closes the macOS popup and shows a "connected" bubble under the menu bar icon.

If UCLA rejects the login twice in a row it stops for 10 minutes, so a wrong password can't get your account locked.

## Where your password goes

Your password stays in your Mac's Keychain and is only ever sent to the UCLA login form:

- Only to a `*.ucla.edu` address. If a login page's form points anywhere else, nothing is sent.
- Over HTTPS. If the form is linked over plain HTTP, the app tries the same UCLA address over HTTPS first and uses it when it answers.
- Only if the portal has no HTTPS at all does it send it over plain HTTP, the same way the macOS popup would, and the log says so.
- Never through a redirect to a different host, or from HTTPS down to HTTP.

Nothing is stored anywhere but your Mac, and nothing is sent to anyone but UCLA.

It reads your login from the Keychain once and keeps it in memory. Up to v1.0.0 it read the Keychain on every check, and macOS leaks a little memory on each read, so after a couple of weeks the app could be using several GB. Now it only reads it again after you change your login or UCLA rejects one.

## Install

1. Download `Bruin-WiFi-Auto-Login.dmg` from the [latest release](https://github.com/johnaqu1no/Bruin-WiFi-Auto-Login/releases/latest).
2. Open it and drag **Bruin WiFi Auto-Login** onto the Applications folder.
3. Open it from Applications and enter your UCLA Logon ID and password.

Coming from UCLA WiFi Login? Quit it, delete it from Applications and install this one. Your saved login carries over.

It opens on its own when you log in to your Mac. Use the menu bar icon to sign in by hand, change your login, open the log or turn off "Open at Login".

The log lives at `~/Library/Logs/ucla-wifi-login.log` if something goes wrong.

## Building it yourself

You need Xcode or the Command Line Tools.

```sh
./build.sh
```

That writes `build/Bruin WiFi Auto-Login.app` and `build/Bruin-WiFi-Auto-Login.dmg`. It signs with your Developer ID if you have one and notarizes when a `ucla-notary` notarytool profile is saved. Set `NOTARIZE=0` to skip notarizing.

## License

MIT, see [LICENSE](LICENSE).

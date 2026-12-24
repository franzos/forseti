# User Guide

For people using an account on a site that runs Forseti. You don't need to install or configure anything; this covers the self-service pages you'll see when you sign in, create an account, or manage your profile. If you run the service, see the [operator guide](./operator-guide.md); if you're building an app against it, see the [integration guide](./integration-guide.md).

## Signing in

Enter your email and password on the login page. If the site has other sign-in methods enabled (a social or enterprise login), you'll see them as buttons on the same page. After signing in you're returned to the app you came from.

Some apps route you into a specific organization when you sign in. If you're not already a member, you may see a one-time "Join `<Org>`?" page asking you to confirm before you continue; you can also choose to continue without joining. You won't be asked again once you've joined.

## Creating an account

The registration page asks for your email and a password, plus whatever profile fields the operator has configured. Some sites verify your email address before the account is fully active; if so, you'll get a message with a link or code to confirm.

## Recovering access

If you've forgotten your password, use the "forgot password" link on the login page. You'll receive a recovery link or code by email, then get to set a new password. Recovery is rate-limited, so if a message doesn't arrive, wait a moment before trying again.

## Two-factor authentication (2FA)

From your account settings you can turn on a second factor for extra protection. The usual option is an authenticator app (TOTP): scan the QR code, enter the six-digit code to confirm, and save the recovery codes somewhere safe. After that, sign-in asks for a code from your app in addition to your password.

## Managing your account

The account settings pages let you update your profile and email, change your password, manage your 2FA methods, and review or end active sessions.

Changing your password asks for your current one first, except right after you recover your account. If you've forgotten it, use the "forgot password" link and set a new one from there. Some sites don't ask for the current password at all.

If you signed in through your organization, some sites don't let you change your email address, set a first password, add a passkey or link another sign-in provider in that session. Sign in with your own password, passkey or provider first. If you don't have one, sign out and use the "forgot password" link: the code goes to your email address, and you can set a password from there.

## Connected apps and consent

When an app asks to use your account, you'll see a consent screen listing what it wants access to. It also says where you'll be sent back to: the app's web address, or an app on your own device. You can approve or decline.

Some devices (a TV, a command-line tool) show you a short code instead of opening a browser. Open the address the device shows, check that the code on the "Connect a device" page matches the one on the device, and sign in. You're always asked to approve a device, even for an app you've approved before; continue only if you started that sign-in yourself. Sites that support it let you review and revoke previously connected apps from your account settings.

## Signing out

Use the sign-out option to end your session. Depending on how the site is set up, this may also sign you out of the connected apps you reached through it.

# Device authorization (RFC 8628) verify and done screens

device-verify-page-title = Approve Linux login
device-verify-card-title = Approve a Linux login
device-verify-prompt = Did you just start this login?
device-verify-host = Linux login as { $user } on host { $host } (host { $hostid }).
device-verify-warning = Only approve if you started this on that machine. If you didn't, close this page - approving lets whoever started it sign in as { $user }.
device-verify-approve = Yes, this was me - continue
device-verify-cancel = No, cancel
device-verify-code-title = Connect a device
device-verify-code-prompt = Enter the code shown on your device to continue.
device-verify-code-confirm = Check that this code matches the one shown on your device.
device-verify-code-submit = Continue

# Shown when the signed-in account is not the one the login was started for.
# Deliberately names neither the target account nor the host.
device-verify-foreign-prompt = This login isn't for your account.
device-verify-foreign-body = Someone started this login for a different account. If it was you, sign in as that account and open the link again.
device-verify-foreign-cancel = Cancel this login

device-done-title-cancelled = Sign-in cancelled
device-done-card-title-cancelled = Sign-in cancelled
device-done-body-cancelled = The device that started this sign-in has been told it was refused.

device-done-title-error = Sign-in not approved
device-done-title-ok = Sign-in approved
device-done-card-title-error = We couldn't approve that sign-in
device-done-card-title-ok = Approved
device-done-body-error = That code may have expired or already been used. Start the sign-in again on your device to get a fresh code.
device-done-body-ok = You can return to your device, the sign-in will continue there.
device-done-body-safe = It's safe to close this page.

# Recover access to the Debian panel

If you still know the current password, use the panel's account settings instead.
For a forgotten password, sign into the installed Debian server as a trusted
operator with root access and open an interactive terminal. Then run:

```bash
runuser -u connect-hub-re -- /usr/lib/connect-hub-re/connect-hub \
    --database /var/lib/connect-hub-re/connect-hub.sqlite \
    recover-admin --username admin
```

Replace `admin` with the exact existing administrator login. Enter the new
password twice at the hidden prompts. Do not pipe it or put it in a command,
file, ticket, or chat. Sign back in on your panel's usual HTTPS address.

This command applies only to the installed Rust Edition SQLite database. It
does not create accounts, initialize or migrate files, expose a web recovery
endpoint, or restart the instance. It revokes all existing sessions for that
administrator and does not change other accounts, network data, or snapshots.

From 1.0.9 password recovery preserves enrolled MFA by default. If **all**
second factors and recovery codes are lost, a trusted local SQLite operator
may explicitly add `--reset-mfa` to the interactive recovery command. This
clears all TOTP/passkey/recovery factors and revokes sessions. Re-enrol MFA
immediately. It is not a network API.

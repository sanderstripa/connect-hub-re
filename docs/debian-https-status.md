# Local HTTPS certificate status

The authenticated `GET /api/v1/maintenance/https-certificate` endpoint
and Settings certificate card inspect the actual peer certificate offered
by the configured local HTTPS listener. The destination is fixed to IPv4
loopback and the configured HTTPS port; the configured DNS name or IP is
used for strict OpenSSL chain and name validation. No caller-supplied host,
DNS request, application request, credential, certificate installation,
renewal or private-key read is performed.

The command uses the system trust store and `-verify_return_error`. If
OpenSSL provides the public leaf on a rejected handshake, the card can
display that leaf as **untrusted** with the verification code, never as
accepted. A self-signed demo will normally appear untrusted in the system
store, even if a client separately pins the demo certificate. Incomplete
or unexpected output is reported as unknown. Only public subject, issuer,
validity interval and SHA-256 fingerprint are returned, never raw OpenSSL
transcripts, session output or private material. The result is a local
snapshot, not proof of public DNS, public CA issuance or renewal.

References: [OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/),
[OpenSSL x509](https://docs.openssl.org/3.5/man1/openssl-x509/).

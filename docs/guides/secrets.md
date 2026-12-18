# Secrets for an application

Kagi keeps named secrets for the applications a person runs: a mail password,
an API key, a certificate. A person stores one with the `kagi` command, and an
application's modules read it through Fluxor's `secret` contract. Each item is
one sealed file. The key it is sealed under is derived from the platform's root
key and is never written down; on Linux the root is kept by systemd-creds.

## The command

```
fluxor install packaging/applet/kagi/workload.toml --name kagi

kagi store mail/work host=smtp.example.com username=me password=-
kagi store api-key                    # prompts, without echo
kagi store tls/key @- < key.pem       # standard input, to its end
kagi get mail/work.username
kagi get mail/work.password --reveal
kagi list mail/
kagi rm mail/work
kagi status
```

An item has one value or several named fields. `host`, `port` and `username`
are plain; every other field is secret, and `kagi get` shows it only with
`--reveal`. That catches a slip. It is not proof of who is asking.

`-` reads one line. A value given as an argument works and stays in the shell's
history.

The account's root key is made the first time a command needs one at a
terminal, or by `fluxor vault init`. Its recovery code is shown once: keep it
off the machine.

## In an application

Include the `kagi_secrets` stack and a `key_vault`. There is no path, key or
environment variable to set.

```toml
# fluxor.toml
[uses.stacks]
secrets = "kagi_secrets"
```

```yaml
include:
  - stack: "@secrets"
    as: secrets
modules:
  - name: key_vault
    seal: none
```

A module that uses a secret claims the contract in its manifest and reads the
item by name:

```toml
[[resources]]
requires_contract = "secret"
access = "read"
```

The stack takes the application's name and the person's data directory from the
launch, so the graph runs as a package (`fluxor exec`, or `fluxor run` of the
package).

## As a service

A user service finds its user's keychain with nothing in its unit. Lingering
(`loginctl enable-linger <user>`) starts it at boot with nobody logged in.

A system service has no account's root key, so its unit hands it one, made as
root (`docs/hosts/linux/runtime.md` in Fluxor):

```ini
[Service]
User=mailer
LoadCredentialEncrypted=fluxor-root:/etc/fluxor/root.cred
Environment=XDG_DATA_HOME=/var/lib/mailer
```

Its items are then kept under `/var/lib/mailer/kagi`, apart from any person's.

## On a board

Nobody launches a board's graph, so it names the application and the directory
itself, and composes the volume the items are kept on:

```yaml
include:
  - stack: kagi_secrets
    as: secrets
    params: { app: conclave, dir: /kagi }
```

On a Pi 5 the volume is FAT32 on the NVMe (`nvme`, then `fat32`), and the root
key is the device key in its OTP. A board with none keeps nothing and reads
nothing: every request is refused, and nothing is written in the clear instead.
On FAT32 an item's name is at most 55 characters.

The RP2350 is not yet supported.

## Who may read what

An application owns every item under its package's name: `conclave` reads and
writes `conclave/…`. It reads any other item only once the person allows it, and
can never change one:

```
kagi allow conclave mail/work
kagi deny conclave mail/work
```

The `kagi` command reaches every item.

On Linux this is a rule between cooperating applications, not a boundary.
Anything a person runs can reach the same root key. What the sealing protects is
the files: a copied disk or a backup opens nothing.

## Sending mail

Wave's `smtp` takes the name of an item in a submission's `mail-account` field.
The item holds `host`, `username`, `password` and, when it is not 465, `port`.
`smtp` logs in to that host and no other, so the application that asks handles a
name and never the password.

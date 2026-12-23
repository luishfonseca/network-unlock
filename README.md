# Network Unlock: Unattended disk decryption over mTLS
```mermaid
sequenceDiagram
    participant Server
    participant Client
    Note over Client,Server: TRUSTED INTERNAL NETWORK (register port 9744)
    Note over Server: Detect live global IPv6,<br>rotate TLS cert if changed
    Note over Client: Auto-detect internal & public IPv6,<br>generate ephemeral TLS KEY and CERT<br>with both IPs in subjectAltName
    Note over Client: Generate Na and Nb,<br>enroll Na XOR Nb<br>on LUKS key slot
    Client->>Server: Register(hash(CERT), Na)
    Note over Server: Store sourceIP,<br>hash(CERT)<br>and Na with TTL
    Server-->>Client: SERVER_CERT (live IPv6 in SAN)
    create participant Boot@{ "type" : "database" } as Boot Partition
    Client->>Boot: Nb, CERT,<br> KEY, SERVER_CERT
    Note over Client: REBOOT
    Note over Client,Server: PUBLIC NETWORK (unlock port 9745)
    destroy Boot
    Boot-->>Client: Nb, CERT,<br>  KEY, SERVER_CERT
    Note over Client: Extract server IPv6 from SERVER_CERT SAN
    Client->>Server: Unlock() over mTLS<br>(require client cert without verifying)
    Note over Server: If within TTL and no<br>previous hit, compare cert<br>against hash(CERT), and<br>stored and new sourceIPs<br>against subjectAltName
    Server-->>Client: Na
    Note over Client: Unlock disk with<br>Na XOR Nb
```

## CLI

```sh
# Server (internal mesh bind, wildcard [::] unlock listener)
network-unlock serve --bind <nebula-ipv6>          # --register-port 9744, --unlock-port 9745

# Client shutdown (auto-detects internal & public IPv6)
network-unlock prepare --server <host-or-ip>       # --register-port 9744

# Client initrd (reads server IPv6 from peer.crt SAN)
network-unlock unlock --fifo /run/unlock/fifo      # --unlock-port 9745

# Client boot
network-unlock cleanup
```

## Threat Model

- Internal network is trusted, e.g. VPN mesh, nodes are not.
- A compromised network unlock server won't collude with an external attacker.
- Attacker has full access to the public network.
- Attacker has eventual access to the disk and can recover any deleted file.

Any full disk encryption unlocking scheme of a remote machine without a TPM, e.g. SSH-ing into a dropbear initramfs, is vulnerable to the same attacker: someone who can read your unencrypted /boot partition and sit on your network. Against dropbear, they extract the SSH host key from the initramfs, impersonate your server, and capture the passphrase you type.

This protocol doesn't strive to be stronger than that, it accepts the same threat model. An attacker with disk access + network access within the TTL window can steal the ephemeral TLS cert + key from /boot, connect to the server, and retrieve Na. The protocol just removes the human from the loop while being no worse than typing a password over SSH.

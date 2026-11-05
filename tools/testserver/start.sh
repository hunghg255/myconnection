#!/bin/sh
# The default server on 22, and one per restricted algorithm so that a client
# can be checked against each: the port says which one it must use.
cat > /etc/ssh/sshd_config <<'CONF'
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
Subsystem sftp /usr/lib/ssh/sftp-server
CONF
/usr/sbin/sshd -p 22
start() { port=$1; shift; /usr/sbin/sshd -p "$port" "$@"; }
# Ciphers
start 2301 -o Ciphers=aes256-gcm@openssh.com
start 2302 -o Ciphers=aes128-gcm@openssh.com
start 2303 -o Ciphers=aes256-ctr -o MACs=hmac-sha2-256
start 2304 -o Ciphers=aes128-ctr -o MACs=hmac-sha2-512
start 2305 -o Ciphers=aes256-ctr -o MACs=hmac-sha2-256-etm@openssh.com
start 2306 -o Ciphers=aes128-ctr -o MACs=hmac-sha2-512-etm@openssh.com
# Key exchange
start 2311 -o KexAlgorithms=curve25519-sha256
start 2312 -o KexAlgorithms=ecdh-sha2-nistp256
start 2313 -o KexAlgorithms=diffie-hellman-group14-sha256
# Host keys
start 2321 -o HostKeyAlgorithms=ssh-ed25519
start 2322 -o HostKeyAlgorithms=ecdsa-sha2-nistp256
start 2323 -o HostKeyAlgorithms=rsa-sha2-256
start 2324 -o HostKeyAlgorithms=rsa-sha2-512
# Rekeys often: every 1 MB
start 2331 -o RekeyLimit=1M
/usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf &
exec tail -f /dev/null

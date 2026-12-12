#!/bin/sh
# Prepares a disposable local OpenSSH server for the integration tests.
# ONLY run this inside a throw-away container or VM: it creates test users,
# sets a root password and starts sshd on 127.0.0.1:2222.
#
# Usage: sudo sh tests/integration/setup-local-sshd.sh /tmp/cbm-it
set -eu

WORK="${1:-/tmp/cbm-it}"
PORT="${CBM_IT_PORT:-2222}"
mkdir -p "$WORK" /run/sshd

# Users: password login, key login with passphrase, sudo (password) user,
# sudo NOPASSWD user.
for u in cbmpass cbmkey cbmsudo cbmnopass; do
  id "$u" >/dev/null 2>&1 || useradd -m -s /bin/sh "$u"
done
echo 'cbmpass:pass-Word-1' | chpasswd
echo 'cbmkey:key-Word-1' | chpasswd
echo 'cbmsudo:sudo-Word-1' | chpasswd
echo 'cbmnopass:nopass-Word-1' | chpasswd
echo 'root:root-Word-1' | chpasswd

echo 'cbmsudo ALL=(ALL:ALL) ALL' > /etc/sudoers.d/cbm-it-sudo
echo 'cbmnopass ALL=(ALL:ALL) NOPASSWD: ALL' > /etc/sudoers.d/cbm-it-nopass
chmod 0440 /etc/sudoers.d/cbm-it-sudo /etc/sudoers.d/cbm-it-nopass
visudo -cf /etc/sudoers.d/cbm-it-sudo >/dev/null
visudo -cf /etc/sudoers.d/cbm-it-nopass >/dev/null

rm -f "$WORK/id_ed25519" "$WORK/id_ed25519.pub"
ssh-keygen -q -t ed25519 -N 'key-phrase-1' -f "$WORK/id_ed25519" -C cbm-it
install -d -m 700 -o cbmkey -g cbmkey /home/cbmkey/.ssh
install -m 600 -o cbmkey -g cbmkey "$WORK/id_ed25519.pub" /home/cbmkey/.ssh/authorized_keys
chmod 644 "$WORK/id_ed25519"
# Same key as PuTTY file (format 3, Argon2id), if puttygen is installed.
if command -v puttygen >/dev/null 2>&1; then
  printf 'key-phrase-1' > "$WORK/pp"
  puttygen "$WORK/id_ed25519" --old-passphrase "$WORK/pp" -P --new-passphrase "$WORK/pp" -O private -o "$WORK/id_ed25519.ppk"
  rm -f "$WORK/pp"
  chmod 644 "$WORK/id_ed25519.ppk"
fi

for t in ed25519 rsa; do
  [ -f "$WORK/host_$t" ] || ssh-keygen -q -t "$t" -N '' -f "$WORK/host_$t"
done

cat > "$WORK/sshd_config" <<CFG
Port $PORT
ListenAddress 127.0.0.1
HostKey $WORK/host_ed25519
PidFile $WORK/sshd.pid
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin yes
UsePAM yes
Subsystem sftp internal-sftp
CFG

if [ -f "$WORK/sshd.pid" ] && kill -0 "$(cat "$WORK/sshd.pid")" 2>/dev/null; then
  kill "$(cat "$WORK/sshd.pid")"; sleep 1
fi
/usr/sbin/sshd -f "$WORK/sshd_config"
echo "sshd listening on 127.0.0.1:$PORT (work dir $WORK)"

# A second daemon with a different host key simulates a changed host key.
sed -e "s/^Port .*/Port $((PORT + 1))/" -e "s#host_ed25519#host_rsa#" -e "s#sshd.pid#sshd2.pid#" \
  "$WORK/sshd_config" > "$WORK/sshd2_config"
if [ -f "$WORK/sshd2.pid" ] && kill -0 "$(cat "$WORK/sshd2.pid")" 2>/dev/null; then
  kill "$(cat "$WORK/sshd2.pid")"; sleep 1
fi
/usr/sbin/sshd -f "$WORK/sshd2_config"
echo "second sshd (different host key) on 127.0.0.1:$((PORT + 1))"
echo "Run: CBM_IT_DIR=$WORK go test -tags integration ./tests/integration/ -v"

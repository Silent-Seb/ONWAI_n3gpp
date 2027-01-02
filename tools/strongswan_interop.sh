#!/bin/sh
# Prepares the strongSwan daemon of this host as the other end for `cargo run --example strongswan`, and undoes it.
#
#   sudo tools/strongswan_interop.sh up      before the run
#   sudo tools/strongswan_interop.sh down    after it
#
# `up` adds to /etc/swanctl connections that only loopback addresses can use, test keys made here and now, and an XFRM interface
# (Linux applies no IPsec to the loopback interface) with the gateway's inner address. It leaves the pre-shared key and the
# UE's certificates and private keys in target/interop/, readable by the user who ran sudo. `down` removes all of it.
set -eu

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "run through sudo, not from a root shell" >&2; exit 1; }

swan=/etc/swanctl
conf=$swan/conf.d/onwai-interop.conf
link=onwai0
out=$(cd "$(dirname "$0")/.." && pwd)/target/interop

down() {
    rm -f "$conf" "$swan"/x509/onwai-interop-*.pem "$swan"/x509ca/onwai-interop-*.pem "$swan"/private/onwai-interop-*.pem
    ip link del "$link" 2>/dev/null || true
    ip addr del 127.0.0.2/32 dev lo 2>/dev/null || true
    nft delete table ip onwai_interop 2>/dev/null || true
}

case "${1:-}" in
down)
    swanctl --terminate --ike onwai-psk --force >/dev/null 2>&1 || true
    swanctl --terminate --ike onwai-rsa --force >/dev/null 2>&1 || true
    swanctl --terminate --ike onwai-ec --force >/dev/null 2>&1 || true
    swanctl --terminate --ike onwai-p256 --force >/dev/null 2>&1 || true
    swanctl --terminate --ike onwai-p384 --force >/dev/null 2>&1 || true
    for n in $(seq 1 9); do
        swanctl --terminate --ike "onwai-resp-$n" --force >/dev/null 2>&1 || true
    done
    down
    swanctl --load-all --noprompt >/dev/null
    rm -f "$out/psk" "$out"/ue-*
    echo "removed"
    exit 0
    ;;
up) ;;
*)
    echo "usage: sudo $0 up|down" >&2
    exit 2
    ;;
esac

down
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj "/CN=ONWAI interop CA" \
    -addext "basicConstraints=critical,CA:TRUE" -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
# gateway certificate: name, key type
certificate() {
    openssl req -new -newkey "$2" $3 -nodes -subj "/CN=gw-$1.onwai.test" -keyout "$tmp/$1.key" -out "$tmp/$1.csr" 2>/dev/null
    printf 'subjectAltName=DNS:gw-%s.onwai.test\n' "$1" >"$tmp/$1.ext"
    openssl x509 -req -in "$tmp/$1.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 2 \
        -extfile "$tmp/$1.ext" -out "$tmp/$1.pem" 2>/dev/null
    install -m 600 "$tmp/$1.key" "$swan/private/onwai-interop-$1.pem"
    install -m 644 "$tmp/$1.pem" "$swan/x509/onwai-interop-$1.pem"
}
# RSA of this size, so that the response does not fit one message and is fragmented
certificate rsa rsa:3072 ""
certificate ec ec "-pkeyopt ec_paramgen_curve:prime256v1"
install -m 644 "$tmp/ca.pem" "$swan/x509ca/onwai-interop-ca.pem"

# UE certificate and key, for the client: curve name, OpenSSL curve, octets of the private value
ue() {
    openssl req -new -newkey ec -pkeyopt "ec_paramgen_curve:$2" -nodes -subj "/CN=ue-$1" \
        -keyout "$tmp/ue-$1.key" -out "$tmp/ue-$1.csr" 2>/dev/null
    printf 'subjectAltName=email:ue-%s@onwai.test\n' "$1" >"$tmp/ue-$1.ext"
    openssl x509 -req -in "$tmp/ue-$1.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial -days 2 \
        -extfile "$tmp/ue-$1.ext" -outform DER -out "$tmp/ue-$1.der" 2>/dev/null
    # the private value follows the version in the ECPrivateKey structure (RFC 5915); the client reads it as hex
    openssl ec -in "$tmp/ue-$1.key" -outform DER 2>/dev/null >"$tmp/ue-$1.sec1"
    at=$(($3 == 32 ? 8 : 9))
    tail -c "+$at" "$tmp/ue-$1.sec1" | head -c "$3" | od -An -v -tx1 | tr -d ' \n' >"$tmp/ue-$1.scalar"
}
ue p256 prime256v1 32
ue p384 secp384r1 48

psk=$(openssl rand -hex 32)

ike=aes256-sha256-ecp256,aes128gcm16-prfsha384-ecp384,aes256gcm16-prfsha512-x25519,aes128-sha1-modp2048
ike=$ike,aes192-sha384-ecp256,aes256-sha512-x25519
esp=aes256-sha256,aes128gcm16,aes256gcm16-esn,aes128-sha1,aes192-sha384,aes256-sha512-esn

# name, how the gateway authenticates, its identity, extra lines of its local section, how the UE authenticates
connection() {
    cat <<CONN
    onwai-$1 {
        version = 2
        local_addrs = 127.0.0.1
        remote_addrs = 127.0.0.1
        proposals = $ike
        encap = yes
        fragmentation = yes
        send_certreq = no
        send_cert = always
        unique = never
        rekey_time = 0
        local {
            auth = $2
            id = $3
            $4
        }
        remote {
            auth = $5
            id = ue-$1@onwai.test
        }
        children {
            net {
                local_ts = 10.99.0.1/32
                remote_ts = 10.99.0.2/32
                esp_proposals = $esp,aes256-sha256-ecp256,aes128gcm16-ecp384
                if_id_in = 79
                if_id_out = 79
                rekey_time = 0
            }
        }
    }
CONN
}

# A connection the daemon starts, towards the client (see the NAT rule below), when something is sent to 10.99.1.N (a trap policy).
# N, IKE proposal, ESP proposal, the daemon's authentication, identity and local line, the client's authentication and identity,
# IKE and Child rekey times
initiating() {
    cat <<CONN
    onwai-resp-$1 {
        version = 2
        local_addrs = 127.0.0.2
        remote_addrs = 127.0.0.1
        remote_port = 15500
        proposals = $2
        encap = yes
        fragmentation = yes
        send_certreq = no
        send_cert = always
        unique = never
        rekey_time = $9
        rand_time = 0
        local {
            auth = $4
            id = $5
            $6
        }
        remote {
            auth = $7
            id = $8
        }
        children {
            net {
                local_ts = 10.99.1.254/32
                remote_ts = 10.99.1.$1/32
                esp_proposals = $3
                start_action = trap
                if_id_in = 79
                if_id_out = 79
                rekey_time = ${10}
                life_time = 120
                rand_time = 0
            }
        }
    }
CONN
}

{
    echo "connections {"
    connection psk psk gw.onwai.test "" psk
    connection rsa pubkey gw-rsa.onwai.test "certs = onwai-interop-rsa.pem" psk
    connection ec pubkey gw-ec.onwai.test "certs = onwai-interop-ec.pem" psk
    connection p256 pubkey gw-ec.onwai.test "certs = onwai-interop-ec.pem" pubkey
    connection p384 pubkey gw-ec.onwai.test "certs = onwai-interop-ec.pem" pubkey
    ue=ue-psk@onwai.test
    one=aes256-sha256-ecp256
    initiating 1 $one $one psk gw.onwai.test "" psk $ue 8 4
    initiating 2 aes128gcm16-prfsha384-ecp384 aes128gcm16-ecp384 psk gw.onwai.test "" psk $ue 8 4
    initiating 3 aes256gcm16-prfsha512-x25519 aes256gcm16-esn psk gw.onwai.test "" psk $ue 0 0
    initiating 4 aes128-sha1-modp2048 aes128-sha1 psk gw.onwai.test "" psk $ue 8 4
    initiating 5 $one aes256-sha256 pubkey gw-rsa.onwai.test "certs = onwai-interop-rsa.pem" psk $ue 0 0
    initiating 6 $one aes256-sha256 pubkey gw-ec.onwai.test "certs = onwai-interop-ec.pem" psk $ue 0 0
    initiating 7 $one aes256-sha256 psk gw.onwai.test "" pubkey ue-p256@onwai.test 0 0
    initiating 8 $one aes256-sha256 psk gw.onwai.test "" pubkey ue-p384@onwai.test 0 0
    initiating 9 $one aes256-sha256 psk gw.onwai.test "" pubkey ue-p256@onwai.test 0 0
    echo "}"
    echo "secrets {"
    echo "    ike-onwai {"
    echo "        id-gw = gw.onwai.test"
    echo "        id-psk = ue-psk@onwai.test"
    echo "        id-rsa = ue-rsa@onwai.test"
    echo "        id-ec = ue-ec@onwai.test"
    echo "        secret = 0x$psk"
    echo "    }"
    echo "}"
} >"$conf"

ip link add "$link" type xfrm dev lo if_id 79
ip addr add 10.99.0.1/32 dev "$link"
ip link set "$link" up
ip route add 10.99.0.2/32 dev "$link" src 10.99.0.1
# the inner and outer addresses of the connections the daemon starts
ip addr add 10.99.1.254/32 dev "$link"
ip route add 10.99.1.0/24 dev "$link" src 10.99.1.254
ip addr add 127.0.0.2/32 dev lo
# With `remote_port` not 500 the daemon starts on port 4500 with the non-ESP marker, but a trap still sends to 4500, which the
# daemon itself holds. So what these connections send there is redirected to the client's port; connection tracking translates
# the answers back
nft -f - <<NFT
table ip onwai_interop {
    chain output {
        type nat hook output priority -100;
        ip saddr 127.0.0.2 ip daddr 127.0.0.1 udp dport 4500 dnat to 127.0.0.1:15500
    }
}
NFT

swanctl --load-all --noprompt

install -d -o "$SUDO_USER" -m 700 "$out"
printf '%s\n' "$psk" >"$tmp/psk"
install -o "$SUDO_USER" -m 600 "$tmp/psk" "$out/psk"
for f in ue-p256.der ue-p256.scalar ue-p384.der ue-p384.scalar; do
    install -o "$SUDO_USER" -m 600 "$tmp/$f" "$out/$f"
done
echo "ready: now run, without sudo: cargo run -p onwai-n3gpp --example strongswan"

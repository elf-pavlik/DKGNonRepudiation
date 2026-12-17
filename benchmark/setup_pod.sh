#!/bin/bash
# Creates the benchmark resources in the pod of the running solid-css container (my-pod/bench/):
#   public-<size>, wpublic-<size>  readable and writable by anyone (the baseline)
#   dual-<size>, wdual-<size>      dual-mode ACR: NRRead/NRWrite for the private clinic,
#                                  plain Read/Write for the public hospital
#   oidc-<size>, woidc-<size>      Read/Write for the WebID of the Solid-OIDC baseline (oidc.py)
#   profile.ttl                    that WebID document, readable and writable by anyone, so that
#                                  oidc.py can add the ownership token when it links the WebID
# Recreating the container loses them: run this again.
# usage: setup_pod.sh [sizes in bytes, default 1024 10240 102400 1048576]
SIZES="${*:-1024 10240 102400 1048576}"
docker exec -e SIZES="$SIZES" solid-css sh -c '
# the pod root is the -f argument of the server (/data, or /pod in the reference environment)
ROOT=$(tr "\0" "\n" < /proc/1/cmdline | grep -A1 "^-f$" | tail -1)
mkdir -p $ROOT/my-pod/bench && cd $ROOT/my-pod/bench
WEBID="http://localhost:3002/my-pod/bench/profile.ttl#me"
cat > profile.ttl <<EOF
@prefix solid: <http://www.w3.org/ns/solid/terms#>.
<#me> solid:oidcIssuer <http://localhost:3002/>.
EOF
cat > profile.ttl.acr <<EOF
@prefix acl: <http://www.w3.org/ns/auth/acl#>.
@prefix acp: <http://www.w3.org/ns/solid/acp#>.
<#r> a acp:AccessControlResource; acp:resource <./profile.ttl>; acp:accessControl <#public>.
<#public> a acp:AccessControl; acp:apply [ a acp:Policy; acp:allow acl:Read, acl:Write; acp:anyOf [ a acp:Matcher; acp:agent acp:PublicAgent ] ].
EOF
for s in $SIZES; do
  head -c $s /dev/zero | tr "\0" "a" > public-$s.txt; cp public-$s.txt dual-$s.txt; cp public-$s.txt wpublic-$s.txt; cp public-$s.txt wdual-$s.txt
  cp public-$s.txt oidc-$s.txt; cp public-$s.txt woidc-$s.txt
  for k in oidc woidc; do cat > $k-$s.txt.acr <<EOF
@prefix acl: <http://www.w3.org/ns/auth/acl#>.
@prefix acp: <http://www.w3.org/ns/solid/acp#>.
<#r> a acp:AccessControlResource; acp:resource <./$k-$s.txt>; acp:accessControl <#webid>.
<#webid> a acp:AccessControl; acp:apply [ a acp:Policy; acp:allow acl:Read, acl:Write; acp:anyOf [ a acp:Matcher; acp:agent <$WEBID> ] ].
EOF
  done
  for k in public wpublic; do cat > $k-$s.txt.acr <<EOF
@prefix acl: <http://www.w3.org/ns/auth/acl#>.
@prefix acp: <http://www.w3.org/ns/solid/acp#>.
<#r> a acp:AccessControlResource; acp:resource <./$k-$s.txt>; acp:accessControl <#public>.
<#public> a acp:AccessControl; acp:apply [ a acp:Policy; acp:allow acl:Read, acl:Write; acp:anyOf [ a acp:Matcher; acp:agent acp:PublicAgent ] ].
EOF
  done
  for k in dual wdual; do cat > $k-$s.txt.acr <<EOF
@prefix acl: <http://www.w3.org/ns/auth/acl#>.
@prefix acp: <http://www.w3.org/ns/solid/acp#>.
<#r> a acp:AccessControlResource; acp:resource <./$k-$s.txt>; acp:accessControl <#dual>.
<#dual> a acp:AccessControl;
  acp:apply [ a acp:Policy; acp:allow acl:NRRead, acl:NRWrite; acp:allOf [ a acp:Matcher;
    acp:agent "did:web:bboi.solidcommunity.net:public"; acp:issuer "did:web:secureissuer.solidcommunity.net:public"; acp:client "did:web:privateclinic.solidcommunity.net:public" ] ];
  acp:apply [ a acp:Policy; acp:allow acl:Read, acl:Write; acp:allOf [ a acp:Matcher;
    acp:agent "did:web:bboi.solidcommunity.net:public"; acp:issuer "did:web:secureissuer.solidcommunity.net:public"; acp:client "did:web:publichospital.solidcommunity.net:public" ] ].
EOF
  done
done'
curl -s -o /dev/null -w 'public-1024: %{http_code}\n' http://localhost:3002/my-pod/bench/public-1024.txt
curl -s -o /dev/null -w 'oidc-1024 (expect 401): %{http_code}\n' http://localhost:3002/my-pod/bench/oidc-1024.txt
curl -s -o /dev/null -w 'dual-1024 (expect 401): %{http_code}\n' http://localhost:3002/my-pod/bench/dual-1024.txt

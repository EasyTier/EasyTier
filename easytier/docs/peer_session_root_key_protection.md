# EasyTier Trust Model and Session Root Key Protection (Revised)

## TL;DR

- **Problem.** In secure mode, direct connections use Noise XX. The server sends the session key in Msg2 and authenticates the client in Msg3. SYNC can hand an active root to an unauthorized handshake peer. Relay already checks the public key in IK Msg1. Both paths share the session (Sections 1 and 2).
- **Option A.** Admin and credential peers use the same three-message XX handshake for direct connections. Msg1 declares the static public key and adds no secret proof. Msg2 encrypts the root using one-shot Noise N. CREATE delivers only an inactive candidate, SYNC delivers the root only to the original bound public key while it remains authorized, and JOIN carries no root. The server commits after validating Msg3. Relay retains IK and shares the downgrade protection tag with direct connections (Sections 3 and 4).
- **Latency and multiple admins.** The client still receives the CREATE or SYNC root in 1 RTT. A peer with a credential issued by A can connect directly to B once B has synchronized the authorization, without knowing B's public key in advance. The existing credential format and OSPF authorization distribution are reused (Section 3.1).
- **Compatibility and cost.** Legacy interoperability remains available for IDs that have yet to upgrade, so legacy sessions still carry the risk of unauthenticated SYNC. The first upgrade rotates the root, and upgraded IDs reject the legacy protocol. The implementation breakdown in Section 6 estimates 8 production files, 400–700 lines of production code, and another 450–800 lines of tests. The design has yet to be implemented, and the security of combining XX and N remains subject to review.

This document examines `upstream/main` at `0d77b453e3b0aaa391bb7503f8b9feaa002d175c` and the legacy release `v2.6.4` (`8428a89d`). **Source** indicates behavior directly confirmed in these revisions. **Inference** indicates a consequence derived from that behavior. **Design** and **Estimate** remain to be validated. No complete attack reproduction, interoperability testing, or latency measurements were performed.

Mainline file paths are relative to `easytier-core/src/peers/` by default. `peer_conn.rs` and `peer_session.rs` are under `conn/`, and `peer_ospf_route.rs` is under `route/`. Paths starting with `src/` are relative to `easytier-core/`. Files cited for `v2.6.4` are relative to `easytier/src/peers/`. Snow line numbers refer to `src/` in `snow 0.10.0`, pinned at `Cargo.lock:9164`.

## 1. Who Can Trust Whom

**Trust assumptions.** A network gives its `network_secret` only to admins it fully trusts. Anyone who holds it can manage that network's credentials. Devices that need restricted access receive only a credential. A public shared node can manage its own network and typically lacks the secrets of the foreign networks it serves. Its local privileges do not carry over to those networks.

| Key | Who holds it | What it proves | Source |
| --- | --- | --- | --- |
| `network_secret` | Admins on the same network | A valid HMAC proves possession of the network secret. Multiple admins share it, so HMAC alone cannot identify a specific node | `peer_manager.rs:1221`, `src/instance/management.rs:162`, `context.rs:750`, `v2.6.4 rpc_service.rs:231` |
| Credential private key | The admin generates and stores it, then gives it to one or more authorized credential peers | Serves as the Noise X25519 static private key. The remote peer must still verify that the corresponding public key is authorized | `credential_manager.rs:376`, `credential_manager.rs:388`, `easytier/src/core.rs:923`, `peer_conn.rs:453` |
| Noise ephemeral private key | Each endpoint generates one for this handshake | Helps establish the encrypted channel for this handshake. Alone it establishes neither admin identity nor credential authorization | `peer_conn.rs:851`, Snow `handshakestate.rs:234`, `params/patterns.rs:351` |

**Source.** The authorization record published by an admin contains the public key, permissions, expiration, and `reusable`, and has no fixed peer ID. The authorization proof is an HMAC computed with the network secret. Credential peers without the secret rely on existing trusted route advertisements and cannot verify that HMAC independently. On first contact, either side may lack a trusted public key. A shared node learns only the foreign network's name and digest from the handshake. See `easytier-proto/proto/peer_rpc.proto:8`, `credential_manager.rs:564`, `easytier-proto/src/peer_rpc.rs:47`, `peer_ospf_route.rs:979`, `peer_ospf_route.rs:1013`, and `peer_conn.rs:1537`.

**Source.** The root is the data session key shared by a pair of nodes within one network. Each CREATE generates 32 bytes from the system random source. Each instance stores a `PeerSession` by `(network_name, remote_peer_id)`, and direct and relay paths use the same `PeerSessionStore`. The data layer derives traffic keys from the root for each direction and epoch. See `peer_session.rs:33`, `peer_session.rs:135`, `peer_session.rs:247`, `peer_manager.rs:1088`, `peer_manager.rs:1096`, `src/tunnel/secure_datagram.rs:308`, and `src/tunnel/secure_datagram.rs:391`.

**Inference.** When two devices share a credential, authorization and revocation affect both. The protocol cannot distinguish them by the shared private key alone. They still have separate peer IDs and sessions. Exposure of a credential compromises the identity it represents without directly revealing past roots, other credentials' private keys, or the network secret. Exposure of one pair's root affects both direct and relay traffic for that session. Other pairs have their own roots. The existing routing rules still elect the active ID for a non-reusable credential (`peer_ospf_route.rs:1071`).

## 2. Why Direct Connections Deliver the Root Early

**Source.** Let A initiate the connection and B accept it. In XX, A's static public key reaches B in the third message (Snow `params/patterns.rs:351`).

| Step | Mainline behavior | Source |
| --- | --- | --- |
| A → B, Msg1 | A declares the network, connection ID, algorithm, capabilities, and an optional generation. The packet header contains the source peer ID. B has yet to authenticate A's static identity | `peer_conn.rs:833`, `peer_conn.rs:1083`, `easytier-proto/proto/peer_rpc.proto:352` |
| B → A, Msg2 | B chooses a session action, puts the root returned by that action in the encrypted response, and sends it | `peer_conn.rs:1131`, `peer_conn.rs:1149`, `peer_conn.rs:1157` |
| A → B, Msg3 | B reads A's static public key, checks the binding, and verifies the identity for same-network peers. Cross-network connections have additional admission checks | `peer_conn.rs:1174`, `peer_conn.rs:1192`, `peer_conn.rs:1203`, `peer_conn.rs:1208`, `peer_manager.rs:2115` |

**Source.** B chooses an action as shown below. When the direct path chooses the action, it passes `None` as the remote public key to `upsert_responder_session`, so the public key check returns immediately. B receives the client's static public key and checks the binding in Msg3, after sending Msg2 (`peer_conn.rs:1131`, `peer_conn.rs:1136`, `peer_session.rs:125`, `peer_session.rs:159`, `peer_session.rs:330`, `peer_conn.rs:1157`, `peer_conn.rs:1192`, `peer_conn.rs:1203`).

| Valid session at B | Generation supplied by A in Msg1 | Action | B's Msg2 and state changes |
| --- | --- | --- | --- |
| None | Any | CREATE | Generate a random root and write the session to the shared store before returning it (`peer_session.rs:134`, `peer_session.rs:148`, `peer_session.rs:153`) |
| Present | Present and equal | JOIN | Reuse the object and omit the root (`peer_session.rs:161`) |
| Present | Missing or different | SYNC | Return the existing root and an epoch for synchronization (`peer_session.rs:170`) |

**Inference, without a complete attack reproduction.** Msg2 encryption protects the link, while the handshake initiator can read the response. If an unauthorized connection reaches the listener and takes the SYNC path for an active session, rejecting Msg3 later cannot take back the root already delivered. The confidentiality and authenticity of that session's data during the affected period can no longer depend on that key. CREATE also publishes its candidate too early. Passively observing an encrypted handshake and receiving a response as a handshake peer have different prerequisites. See the table above, `src/tunnel/secure_datagram.rs:391`, and `src/tunnel/secure_datagram.rs:690`.

**Source and inference.** The relay initiator obtains the destination public key beforehand. After opening IK Msg1, the responder compares the initiator's static public key with the routing public key for that peer ID before selecting an action and constructing Msg2. With a trusted routing public key, the authentication-order issue described above for XX does not arise. The direct path can still access that same root, and switching to relay does not automatically rotate it. See `relay_peer_map.rs:176`, `relay_peer_map.rs:389`, `relay_peer_map.rs:620`, `relay_peer_map.rs:633`, `relay_peer_map.rs:648`, and `relay_peer_map.rs:663`.

## 3. Option A Adds Encryption Only to the Root in XX Msg2

**Design principle.** Updated peers on both ends always protect the root automatically, with no configuration. Direct connections retain the existing three-message XX handshake. Only CREATE and SYNC use one-shot Noise N to encrypt the root. JOIN carries no root. A connection maintains a single interactive handshake state, with no IX and no additional messages on the wire.

**Encrypt an existing root only to the original public key bound to that session, and only while the key remains authorized.** Updated peers check the original binding before sending Msg2. B compares the Msg1 declaration with the original binding without writing to it, and rejects SYNC if it lacks a trusted binding or the public keys differ. The comparison in `peer_session.rs:326` is reusable, but that method fills in an empty binding, so this path must avoid the write (`peer_session.rs:340`, `v2.6.4 peer_session.rs:296`).

### 3.1 Direct Handshake Shared by Admin and Credential Peers

**Design.** Client C can be an admin or a credential peer, and server B is a same-network admin. Both client types use the same messages, encryption, binding checks, and commit timing. They differ only in the evidence B uses to authenticate Msg3, so admins need no separate protocol branch.

```text
C ── XX Msg1 (client_static_pubkey) ────────► B   Declare the static public key without secret_proof
C ◄─ XX Msg2 (encrypted_root_key) ────────── B   Check recipient eligibility for the action, encrypt the CREATE or SYNC root
C ── XX Msg3 (existing authentication) ────► B   Confirm key possession, then check identity, authorization, and binding before commit
```

1. **Msg1.** C adds only its 32-byte X25519 static public key to the existing fields. B looks up the session by network name and remote peer ID without making changes. The first message neither proves C's possession of the private key nor determines its role (`easytier-proto/proto/peer_rpc.proto:352`, `peer_conn.rs:1083`, `peer_session.rs:33`).
2. **Msg2.** B checks the authorization evidence available at that point. CREATE has no old session to compare. Even if C's public key is unknown, B can only encrypt and deliver an inactive candidate unique to this handshake. SYNC requires current authorization and the original binding before B can deliver the existing root. B refuses delivery if the evidence is insufficient. JOIN carries no root. C validates the XX response, the server's authentication evidence, and the field combination. It sends Msg3 only after successfully decrypting the root when the action requires one. Mainline authenticates the server and processes the root after sending Msg3, so implementation must change that order (`peer_conn.rs:879`, `peer_conn.rs:917`, `peer_conn.rs:938`, `peer_conn.rs:961`).
3. **Msg3.** B validates XX and both connection IDs, checks that the XX-authenticated static key matches the Msg1 declaration and any original binding, and confirms the identity as shown below. B publishes the session only after admission and the commit checks in Section 4 succeed (`peer_conn.rs:1174`, `peer_conn.rs:1180`, `peer_conn.rs:1192`, `peer_conn.rs:1208`).

| C's identity | Evidence B checks in Msg3 | Reusable source |
| --- | --- | --- |
| Admin | Verify the HMAC of the handshake hash against the current `network_secret` and require `NetworkSecretConfirmed`. The proof field alone cannot establish admin privileges | `peer_conn.rs:753`, `peer_conn.rs:807`, `context.rs:913`, `v2.6.4 peer_conn.rs:718` |
| Credential peer | Look up the XX-authenticated public key in local issuance records or `OspfCredential` authorization synchronized through OSPF, then recheck expiration and revocation | `context.rs:956`, `context.rs:964`, `credential_manager.rs:398`, `credential_manager.rs:583`, `peer_ospf_route.rs:1031`, `peer_ospf_route.rs:1836`, `v2.6.4 peer_ospf_route.rs:553` |

**Session ownership.** Admins on the same network share `network_secret`, so the HMAC can establish only network-level privileges. The root belongs to the session identified by `(network_name, remote_peer_id)`. Even if another admin holds the same secret, B must refuse a request for that session's root made with a different public key. This maintains session ownership when the admins fully trust one another.

**Authorization evidence for SYNC.** Before sending Msg2, B can use only trusted evidence it already has, such as a still-valid admin node or credential authorization. An OSPF `OspfNode` can supply the public key of a known admin, and an `OspfCredential` represents credential authorization. B must also verify the session's original binding. A matching peer ID, generation, or trusted public key alone is insufficient. An expected valid HMAC in Msg3 cannot justify handing out the original root early (`peer_ospf_route.rs:1018`, `peer_ospf_route.rs:1050`, `context.rs:471`, `peer_session.rs:161`).

**Compatibility inference.** An admin that reinstalls, changes keys, and recreates its `PeerManager` gets a fresh random peer ID. A new ID without a matching session takes the CREATE path, so key changes do not require relaxing SYNC. The ID changes when the instance is recreated. With an unchanged ID, a public key change still counts as a binding mismatch (`peer_manager.rs:888`, `v2.6.4 peer_manager.rs:238`, `peer_session.rs:134`, see Section 5.1).

**Multiple admins, source.** Another admin A issues a credential to C and publishes an HMAC-authenticated authorization record through OSPF. B uses the same network's `network_secret` to validate the record and collects unexpired authorizations by public key. The issuance API returns the credential ID, private key, and expiration. See `credential_manager.rs:121`, `credential_manager.rs:564`, `peer_ospf_route.rs:826`, `peer_ospf_route.rs:979`, `peer_ospf_route.rs:1031`, and `easytier-proto/proto/api_instance.proto:369`. Existing cross-admin tests are in `easytier/src/tests/credential_tests.rs:2695`, `easytier/src/tests/credential_tests.rs:2749`, and `easytier/src/tests/credential_tests.rs:2762`. They were not run for this analysis.

**Design.** Once B has synchronized A's authorization, C can connect directly to B without first connecting to A or knowing B's static public key. The issuer and the entry node can differ, so the credential does not embed an entry node's public key. The existing credential format and OSPF authorization distribution are reused. Before authorization arrives, C's declaration cannot substitute for it. B must neither commit the credential's candidate nor deliver an existing root.

**Latency inference.** Measured end to end between C and B, excluding underlying connection setup, authorization synchronization, and retries, C receives and decrypts the root in 1 RTT. If both directions have equal latency, B receives Msg3 in about 1.5 RTT. Receiving the root does not tell C whether B has committed. See `peer_conn.rs:856`, `peer_conn.rs:1157`, and `peer_conn.rs:917` for message ordering.

### 3.2 Encrypting the 32-Byte Root with One-Shot Noise N

**Why generate a separate ephemeral key.** B constructs and encodes the Msg2 protobuf before calling Snow's `write_message()` (`peer_conn.rs:1140`, `peer_conn.rs:1157`, `peer_conn.rs:708`, `peer_conn.rs:711`). Snow generates the XX server's ephemeral key at that call. The key is unavailable when filling in the ciphertext field, and Snow has no standard public interface for reading the ephemeral private key (Snow `handshakestate.rs:36`, `handshakestate.rs:240`). Each encapsulation therefore uses a fresh independent ephemeral key, with no Snow changes or cross-purpose reuse of the XX ephemeral key.

**Specification and design.** Use `Noise_N_25519_ChaChaPoly_SHA256`, which Snow 0.10 supports natively. In this one-way exchange, B is the sender and C the recipient. B selects the recipient's public key as described in Section 3.1, initializes N with it, and writes the 32-byte root once. C reads it once with the corresponding static private key. Both sides then discard their N state. The ciphertext goes directly into the existing XX Msg2. See [Noise §7.4](https://noiseprotocol.org/noise.html#one-way-handshake-patterns), [§14](https://noiseprotocol.org/noise.html#security-considerations), and Snow `params/patterns.rs:311` and `handshakestate.rs:170`.

**Context binding.** Both sides save `get_handshake_hash()` immediately after writing or reading XX Msg1. B has the other parameters when it constructs Msg2. C obtains the same parameters from local state and the XX-validated Msg2. The hash after Msg2 cannot be used to construct the ciphertext because that hash already incorporates the ciphertext itself. See `peer_conn.rs:865`, `peer_conn.rs:1083`, `peer_conn.rs:1117`, `peer_conn.rs:1139`, `peer_conn.rs:1148`, and `peer_conn.rs:873`.

Both sides encode the following values in the same order as N's `prologue`, using unambiguous fixed-width or length-prefixed encodings.

- A purpose identifier dedicated to root encryption, the protocol version, and the direction B → C.
- The handshake hash after XX Msg1, the session's network name, and the actual peer IDs of C and B.
- `a_conn_id`, `b_conn_id`, and C's static public key.
- The CREATE or SYNC action, `b_session_generation`, and `initial_epoch`.

Snow mixes the `prologue` into the handshake hash and uses that hash as AEAD associated data. Noise's HKDF and ChaCha20-Poly1305 handle key derivation and integrity checks, respectively. A context mismatch or a failed tag check terminates the handshake. See [Noise §6](https://noiseprotocol.org/noise.html#prologue) and Snow `handshakestate.rs:81`, `symmetricstate.rs:47`, and `symmetricstate.rs:108`.

**Overhead inference.** `encrypted_root_key` contains a 32-byte one-time ephemeral public key, 32 bytes of ciphertext, and a 16-byte AEAD tag, for a total of 80 bytes. Replacing the original 32-byte field adds about 48 bytes to Msg2, excluding protobuf encoding and the capability declaration. Msg1 also carries the 32-byte client public key. See `src/tunnel/secure_datagram.rs:308` and Snow `handshakestate.rs:242`, `handshakestate.rs:316`, and `constants.rs:3`.

### 3.3 Protection and Its Limits

**Specification and inference.** XX Msg1 provides sender authentication level 0. B can look up existing authorization and must wait until XX Msg3 validates to confirm possession of the corresponding private key. Option A falls short if proof of possession is required before sending any ciphertext ([Noise §7.7](https://noiseprotocol.org/noise.html#payload-security-properties)).

| Scenario | Expected result for Option A, assuming secure keys and correct authorization and binding checks |
| --- | --- |
| Only C's public key is known | Reading the outer XX response does not allow decryption of the root sent to C |
| First CREATE, with C holding the private key corresponding to its declared public key | C can decrypt the fresh candidate. If authentication fails, B destroys the candidate before any active session uses it |
| Holder of another valid credential D | D's private key cannot decrypt the root sent to C |
| Another admin's or credential peer's public key differs from C's original binding | B refuses to send the session's root and preserves the original binding |
| Repeated Msg1 | B neither publishes a candidate nor overwrites an established shared session |
| The Msg3-authenticated public key differs from the Msg1 declaration | B rejects the commit and discards the candidate |

**Forward secrecy boundary.** [Noise §7.7](https://noiseprotocol.org/noise.html#payload-security-properties) assigns recipient confidentiality level 2 to standalone N and level 3 to IX Msg2. A separately retained N ciphertext provides no recipient forward secrecy if C's static private key is later exposed. Normal transmission also has the protection of the outer XX ephemeral key exchange. **The combination of XX and N requires an independent security review. Neither cryptographic equivalence with IX nor IX's security level can be assumed.**

**Identity boundary.** N alone supplies no sender authentication. C still authenticates B using XX and existing trusted evidence. On first contact without a trusted binding, being able to decrypt the root does not identify the intended admin. The added public key is visible in cleartext in XX Msg1, so connections using the same credential may be linkable. See `peer_conn.rs:761`, `peer_conn.rs:779`, [Noise §3](https://noiseprotocol.org/noise.html#message-format), and [§7.7](https://noiseprotocol.org/noise.html#payload-security-properties).

**Public shared nodes.** A node without a foreign network's secret cannot verify that network's HMAC. It must use the foreign network's admission rules and the original binding. A foreign network digest cannot substitute for the admin proof (`foreign_network/mod.rs:904`, `foreign_network/mod.rs:1072`).

#### Why Msg1 Carries No Secret Proof

**Design decision.** Retain the existing encrypted `secret_proof`. When both peers are on the same network and hold the secret, B proves possession in Msg2 and C in Msg3. Each endpoint computes and verifies the HMAC over the handshake hash at the end of the preceding message (`peer_conn.rs:1113`, `peer_conn.rs:900`, `peer_conn.rs:753`, `v2.6.4 peer_conn.rs:1082`, `v2.6.4 peer_conn.rs:875`, `v2.6.4 peer_conn.rs:718`).

**Specification and inference.** The design omits `HMAC(secret, e)`. The first Noise message pattern in XX contains only `e`, followed by the application payload. Snow mixes the public ephemeral key `e` into the handshake hash as it writes it and then mixes in the payload. Authenticating `e` alone leaves out the network name, connection ID, declared static public key, and the peer ID in the packet header. Section 3.2 additionally binds both peer IDs through N's `prologue` ([Noise §7.5](https://noiseprotocol.org/noise.html#interactive-handshake-patterns-fundamental), Snow `params/patterns.rs:351`, `handshakestate.rs:242`, `symmetricstate.rs:101`, `peer_conn.rs:842`, `peer_conn.rs:1083`).

`e` is randomly generated and visible to any observer. Whether the HMAC covers `e` or the entire public context, a cleartext tag offers a passive observer the same kind of evidence for offline password verification. Neither approach prevents replay of the entire packet on its own.

**Risk boundary.** A passive observer cannot directly read the encrypted Msg2 and Msg3 proofs from the normal XX link. A handshake peer can read the payload it receives. **Omitting the first-message proof only avoids introducing a passive offline guessing risk. The existing design lacks the weak-password protection of a password-authenticated key exchange (PAKE).** See `peer_conn.rs:865`, `peer_conn.rs:942`, `peer_conn.rs:1208`, and Snow `params/patterns.rs:354` and `symmetricstate.rs:117`.

**Source.** Both versions accept a string `network_secret` directly through the CLI, TOML, and core configuration paths, without a uniform minimum entropy requirement. HMAC-SHA256 uses the secret's bytes directly without slow password derivation. Its 32-byte output does not increase the original password's entropy. See `easytier/src/core.rs:182`, `easytier/src/core.rs:726`, `src/config/toml.rs:655`, `src/config/mod.rs:151`, `context.rs:750`, `v2.6.4 easytier/src/core.rs:157`, `v2.6.4 easytier/src/core.rs:889`, `v2.6.4 easytier/src/common/config.rs:375`, and `v2.6.4 easytier/src/common/global_ctx.rs:476`.

**Follow-up options.** These measures are independent of root protection and are not prerequisites for interoperability between updated peers.

| Option | Effect and cost |
| --- | --- |
| Deploy with a high-entropy random secret | Generate it using a secure random source. Existing networks with weak passwords need a coordinated key rotation across all admins. The handshake format stays the same |
| Strengthen generation and validation in code | Offer high-entropy random generation, reject known weak values, and provide migration guidance. Length checks cannot guarantee entropy, and slow password derivation can only increase guessing cost |
| Noise PSK | [Noise §9](https://noiseprotocol.org/noise.html#pre-shared-symmetric-keys) defines a 32-byte PSK, and [§14](https://noiseprotocol.org/noise.html#security-considerations) requires 256 bits of entropy. `XXpsk0` mixes the PSK into the first message and can retain three messages. Interoperability between handshake patterns still needs handling, and weak passwords remain a risk. See Snow `params/patterns.rs:505`, `params/patterns.rs:534`, and `builder.rs:109` |
| SPAKE2+ or OPAQUE | Use a password-authenticated key exchange to resist offline guessing based on the handshake transcript. This requires registration, authentication, and record distribution across admins, plus legacy protocol compatibility. Integration cost is high. See [RFC 9383](https://www.rfc-editor.org/rfc/rfc9383.html) and [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html) |

## 4. When to Change the Shared Session

**Source and design.** The existing `upsert_responder_session` updates the shared store during CREATE (`peer_session.rs:148`, `v2.6.4 peer_session.rs:116`), and `apply_initiator_action` can overwrite an existing object (`peer_session.rs:235`). Both sides must separate preparation from commit. B can publish a session only after Msg3 authentication and all admission checks succeed.

**CREATE safety conditions.** A peer holding the private key for an unknown public key can decrypt the random candidate sent to that public key. Before commit, B must keep it out of the shared store, out of the data path, and unavailable for reuse by other connections. Destroy the candidate immediately on authentication failure, timeout, cancellation, or a commit conflict. Even if the same public key reconnects, a new CREATE must generate a fresh root. A candidate that fails authentication can therefore never become the key of an active session (`src/tunnel/secure_datagram.rs:308`).

**Resource limits.** Processing first messages consumes CPU and memory. Acquire one of a bounded number of concurrent permits before creating a candidate. When no permit is available, refuse to create a candidate. Bound the total lifetime from creation to commit and release the permit and temporary state on every exit. The existing Msg3 timeout covers only reception, and idle eviction of published sessions cannot handle private candidates (`peer_conn.rs:1168`, `peer_session.rs:105`).

1. **Read-only selection.** For the network accepted by admission and the remote peer ID, record the session observed by this handshake, its bound public key, its protocol tag, and the local revision, including the case where no entry exists. The handshake alone holds the random CREATE root and candidate object. At this point, leave the public key, existing object's lifetime, and epoch untouched, and keep the candidate private to this connection.
2. **Check before sending.** Separate same-network, Attached, foreign-network, and private-mode admission checks from connection registration. Before Msg2, run the checks that the available evidence permits. SYNC requires a trusted original binding and current authorization at this point. The first upgrade always prepares a new object and a fresh root, even when the generation matches the legacy session. See `peer_manager.rs:382`, `peer_manager.rs:2119`, `peer_manager.rs:2138`, `foreign_network/mod.rs:1024`, and `peer_session.rs:326`.
3. **Handle duplicate messages.** The connection ID and contents of Msg1 can help detect duplicates. B generates `b_conn_id` after receiving Msg1, and the existing XX Msg3 echoes both connection IDs. Even if the deduplication record is lost, Msg1 alone must never replace the root, reset send or receive state, or revoke a connection. A missing generation in SYNC does not imply that the session should be reset (`peer_conn.rs:841`, `peer_conn.rs:1139`, `peer_conn.rs:1185`, `peer_session.rs:170`, `src/tunnel/secure_datagram.rs:344`).
4. **Conditional commit.** Under the same short-held lock, recheck authorization and the expected revision, then atomically publish the session, bound public key, and protocol tag. Eviction and recreation must also recognize an old revision. Order eligibility checks for queueing a message and committing an upgrade consistently, with network I/O outside the lock. Discard uncommitted candidates on conflicts, timeout, or authentication failure. Late direct or relay results must never overwrite the current object. See `peer_session.rs:48`, `peer_session.rs:210`, and `relay_peer_map.rs:675`.

**Tag semantics.** Each endpoint sets the tag when it completes authentication under the new protocol and successfully commits its local session. The direct client validates Msg2, handles the key according to the action, and successfully sends Msg3. The server validates Msg3. Each commits after its own admission checks pass. The relay IK responder verifies the new Msg1 and conditionally commits when replying. The initiator commits after validating the new Msg2. A version declaration in the first message alone cannot set the tag. Neither path waits for a separate acknowledgment. The tag records what the local endpoint has confirmed.

**Design.** Store the tag alongside the public key in the `PeerSessionStore` entry for `(network_name, remote_peer_id)`. Shared nodes use the foreign network namespace admitted for the connection. Direct and relay paths check the same entry when identifying the version, delivering a root, and committing a result. A protected ID rejects legacy handshakes. Missing proof cannot clear the tag. Legacy caches and legacy handshakes already in flight cannot reference the new root. Protection remains in effect for as long as the protected object is usable. Invalidate the old object and unfinished operations before eviction. Clearing the tag cannot restore the old root. See `peer_manager.rs:1088`, `peer_manager.rs:1096`, `peer_manager.rs:2082`, and `peer_session.rs:105`.

**Scope of relay changes.** Retain IK's two messages and the routing public key check, without an additional N encapsulation on the relay path. A cache hit can reuse the session directly. Updated IK must advertise support for shared session protection in its authenticated payload. Both endpoints check the tag, authorization, and binding, then release buffered traffic only after successful commit. Legacy IK must never read or replace an upgraded session. See `relay_peer_map.rs:337`, `relay_peer_map.rs:389`, `relay_peer_map.rs:490`, `relay_peer_map.rs:633`, `relay_peer_map.rs:648`, and `relay_peer_map.rs:686`.

## 5. Why Per-Peer-ID Protection Works

### 5.1 How Version Rollback Differs from Reconnection

**Source.** Mainline randomly assigns a fresh nonzero peer ID each time it creates a `PeerManager`. The configured `instance_id` can survive a restart, while the peer ID is never persisted across processes. Runtime configuration updates keep the current ID. In v2.6.4, creating a `PeerManager` likewise assigns a fresh random ID and creates a new session store. See `peer_manager.rs:192`, `peer_manager.rs:888`, `peer_manager.rs:280`, `peer_manager.rs:1392`, `src/instance/tests.rs:694`, `v2.6.4 peer_manager.rs:238`, and `v2.6.4 peer_manager.rs:246`.

**Inference.** Suppose A previously had ID 17 and B protects the session under `(N, 17)`. A rolls back and restarts with a new ID, 42. B's first lookup of `(N, 42)` will miss the old entry even if `(N, 17)` still exists. B chooses CREATE if no other session matches the new ID. If B rolls back, its own session store is empty. Old entries need no early removal. Mainline scans every 60 seconds and retains sessions that are still valid and either have another reference or have been idle for less than 60 seconds (`peer_session.rs:15`, `peer_session.rs:105`, `peer_manager.rs:2372`).

**Correction.** The claim that the tag would block a previously upgraded client from using legacy SYNC after rollback does not hold on the normal restart path above. While neither side restarts, manual reconnects and hole punching leave the protocols supported by both sides unchanged. The compatibility cost of tagging by ID is therefore small. This assumes that the random IDs do not collide and every updated entry point follows the same rules. Devices that share a credential have separate tags for their respective IDs (`peer_session.rs:33`, `credential_manager.rs:121`).

### 5.2 Why the Same Instance Can Still Take the SYNC Path

**Source.** A legacy XX client puts a generation in Msg1 only when it has a `peer_id_hint` before dialing and finds a valid local session for it. An absent hint does not imply the client lost its session. As long as the legacy server retains the corresponding session, a missing or mismatched generation selects SYNC (`peer_conn.rs:833`, `peer_session.rs:125`, `peer_session.rs:161`, `peer_session.rs:170`).

| Initiation path | Hint passed to the handshake | Source |
| --- | --- | --- |
| Reconnect to a manually configured address | `None` | `src/connectivity/manual/mod.rs:945` |
| TCP or UDP hole punching | Both pass `None` through the same adapter | `src/connectivity/hole_punch/tcp.rs:165`, `src/connectivity/hole_punch/udp/runtime.rs:282`, `src/connectivity/hole_punch/peer_adapters.rs:105` |
| Attached | `None` | `peer_manager.rs:1627` |
| Direct connection planning with a known destination | `Some(dst_peer_id)` | `src/connectivity/direct/mod.rs:944` |
| Relay | The destination ID is known. Look in the shared store first and reuse the session on a cache hit | `relay_peer_map.rs:309`, `relay_peer_map.rs:405` |

**Inference.** If the same legacy client still has ID 17 after disconnecting and the legacy server retains `(N, 17)`, a manual reconnect can use SYNC. This explains repeated early delivery of an existing root in the legacy protocol. After a rollback with a new ID, CREATE applies instead. The actual frequency has not been measured.

### 5.3 Direct Handshake Fields and Legacy Interoperability

**Design.** Keep the original XX message types and field semantics. The updated client advertises support for Option A in Msg1 `features`, and the updated server confirms it in Msg2 `features`, including for JOIN. The proposed field numbers below were checked against `easytier-proto/proto/peer_rpc.proto:352` and `easytier-proto/proto/peer_rpc.proto:361`.

| Message | New protobuf field | Rules for updated peers |
| --- | --- | --- |
| `PeerConnNoiseMsg1Pb` | `optional bytes client_static_pubkey = 7` | Supply the 32-byte public key for the static key pair used in this XX exchange |
| `PeerConnNoiseMsg2Pb` | `optional bytes encrypted_root_key = 12` | CREATE and SYNC set only this field and leave `root_key_32` unset. JOIN leaves both fields unset |

**Source and inference.** Keep the 80-byte ciphertext out of the original `root_key_32` field. v2.6.4 accepts only 32 bytes. CREATE and SYNC return `missing root_key` without a valid root, and JOIN requires a matching local session (`v2.6.4 peer_conn.rs:945`, `v2.6.4 peer_session.rs:167`, `v2.6.4 peer_session.rs:178`). Legacy peers read the entire message with XX and then decode the protobuf with Prost. Prost skips unknown fields, which allows reuse of the first-message format (`v2.6.4 peer_conn.rs:1015`, `v2.6.4 peer_conn.rs:1053`, `v2.6.4 Cargo.lock:6820`, `src/lib.rs:194` in `prost-derive 0.13.5`).

| Direct connection peers | Proposed behavior | Compatibility boundary |
| --- | --- | --- |
| Updated client → updated server | Use XX automatically and encrypt the CREATE or SYNC root with N as described in Section 3 | Rotate the root on the first upgrade and set the tag after the authenticated commit |
| Updated client → legacy server, destination ID has yet to upgrade | The legacy server ignores new fields and sends Msg2 using the original XX. The updated client reads the legacy fields | Establish or reuse only a legacy session and leave the ID untagged |
| Legacy client → updated server, source ID has yet to upgrade | The server uses legacy XX. CREATE and SYNC use the original `root_key_32`. The CREATE candidate is published after authentication | Legacy sessions retain the risk of unauthenticated SYNC |
| Legacy client → legacy server | Use the original protocol | Security properties remain the same |
| Legacy protocol meets an ID already tagged as upgraded in either direction | Direct and relay paths both reject legacy access and preserve the original session | The legacy protocol cannot clear the tag, write back old results, or obtain the upgraded root |

**Recommendation.** Preserve legacy interoperability for IDs that have yet to upgrade. Full legacy interoperability, the original three-message timing, and delivery of an existing root only after authentication cannot all coexist. Eliminating unauthenticated delivery requires rejecting legacy requests that cannot satisfy those conditions. Forcing JOIN cannot recover a legacy client that lost its session.

### 5.4 Limits of Downgrade Protection and First Contact

**Source and inference.** XX incorporates the original payload in the handshake hash before protobuf decoding, including fields that legacy peers ignore. Changing the capability declaration or public key in transit affects subsequent authentication. Including the bytes in the hash alone does not authenticate the sender of Msg1. See `peer_conn.rs:708`, `peer_conn.rs:1049`, Snow `symmetricstate.rs:113` and `symmetricstate.rs:128`, and [Noise §14](https://noiseprotocol.org/noise.html#security-considerations).

**Design.** Use the legacy path in Section 5.3 only when the peer does not advertise the new protocol, the message follows the legacy format, and the corresponding ID has yet to upgrade. Abort immediately if an updated peer omits a required field, supplies conflicting fields or an invalid length, or fails decryption or authentication. Errors and timeouts must never trigger an automatic legacy retry. Both sides check the existing tag when sending the key, accepting the response, and committing. This includes connections without `peer_id_hint` where the initiator learns the destination ID only from Msg2 (`peer_conn.rs:873`).

**First contact.** Without a trusted binding or independent evidence of the version, a legacy-format response does not tell a client whether the server really is a legacy peer. Likewise, an initial message without a capability declaration does not establish the sender's identity. The handshake hash protects the consistency of this exchange while leaving the first-contact trust limitation in place. Legacy relay also authenticates the first IK message. Set a tag only after confirming the new protocol semantics and completing an authenticated commit, so a legacy node's later XX connection is still accepted (`v2.6.4 relay_peer_map.rs:543`, `v2.6.4 relay_peer_map.rs:556`).

## 6. Tradeoffs, Scope, and Validation

### 6.1 Why Choose Option A

**Design judgment and estimates.** The comparison concerns how the server protects a credential peer's root on the first direct connection. All three options aim to deliver the root to the client in 1 RTT. None has been implemented or measured for this comparison. Section 6.2 estimates A by file. B and C only have rough estimates for the whole option. The ranges overlap, so line counts alone cannot determine the choice.

| Criterion | A. Encrypt the root separately in XX | B. Full IX in a compatibility wrapper | C. Separate signature |
| --- | --- | --- | --- |
| Retain existing XX | Yes | Updated peers switch to IX | Yes |
| Change the credential authorization structure | No | No | Typically requires adding a signature verification public key |
| Prove key possession in Msg1 | No | No | Yes, with a trusted verification public key and a signature bound to this first message |
| Maintain two interactive handshake states in parallel | No | Yes, prepare both XX and IX initial messages | No |
| Legacy compatibility | Straightforward protobuf extensions | More complex, with an IX first-message wrapper and response differentiation | Straightforward protobuf extensions |
| Rough production code estimate, excluding tests | 400–700 lines | 500–1,000 lines | 500–1,000 lines |

**Recommendation for A.** The goal is to restrict the recipients of a root with a small patch. A retains XX, existing credentials, OSPF authorization distribution, and the round-trip count. The changes focus on key delivery and the timing of the shared session commit. B must handle two handshakes while interoperating with legacy peers. If proof of possession is required before sending ciphertext, evaluate C and the cost of distributing its verification public key. See the existing patterns and credential structure in Snow `params/patterns.rs:351` and `params/patterns.rs:381`, `credential_manager.rs:376`, and `easytier-proto/proto/peer_rpc.proto:8`.

### 6.2 Production Code Changes and Estimates

**Estimate, before implementation.** Use `0d77b453` as the baseline. Count added and rewritten lines, counting each replacement once and excluding deletions, generated code, and tests. The table outlines an implementation using existing modules. Functions and line numbers refer to the existing source. New fields and commit points are design proposals.

| Repository-relative path | Existing entry points and reason for change | Proposed changes | Production lines |
| --- | --- | --- | ---: |
| `easytier-proto/proto/peer_rpc.proto` | `PeerConnNoiseMsg1Pb` and `PeerConnNoiseMsg2Pb` already have `features` (`peer_rpc.proto:352`, `peer_rpc.proto:361`). `RelayNoiseMsg1Pb` and `RelayNoiseMsg2Pb` do not (`peer_rpc.proto:375`, `peer_rpc.proto:382`) | Add the two bytes fields from Section 5.3 to the direct handshake and reuse `features`. Add a bool to the relay IK request and response to indicate support for updated shared session semantics, using proposed field numbers 6 and 11 respectively. An absent field identifies legacy behavior and prevents a successful IK exchange by itself from tagging a peer as upgraded | 4–8 |
| `easytier-core/src/peers/conn/peer_conn.rs` | `local_features`, `do_noise_handshake_as_client`, and `do_noise_handshake_as_server` (`peer_conn.rs:433`, `peer_conn.rs:817`, `peer_conn.rs:1061`). `NoiseHandshakeResult` currently carries the session directly and installs it in the filter when the handshake returns (`peer_conn.rs:80`, `peer_conn.rs:1284`, `peer_conn.rs:1342`) | Construct and validate the new and legacy fields, save the Msg1 hash, and share the N `prologue` encoding and one-shot encryption and decryption. Change the order in which the client accepts Msg2. Have the server compare the binding first and verify it again with Msg3. Carry a pending operation in the result and install the session in the filter after commit. Log only necessary send and receive metadata, keeping roots, private keys, and proofs out of the logs (`peer_conn.rs:693`, `peer_conn.rs:1019`) | 140–220 |
| `easytier-core/src/peers/conn/peer_session.rs` | `PeerSessionEntry`, `get`, `upsert_responder_session`, and `apply_initiator_action` (`peer_session.rs:52`, `peer_session.rs:83`, `peer_session.rs:116`, `peer_session.rs:186`). Reads refresh the lifetime and writes publish a candidate or change an existing object | Add a read-only snapshot, candidate, revision, and protocol tag. Separate the original public key comparison and commit conditionally against the expected entry. On the first upgrade, replace the object and invalidate old references. Reject late results after eviction. Reuse `invalidate` and the data-layer interfaces (`peer_session.rs:292`, `peer_session.rs:326`, `peer_session.rs:344`) | 110–190 |
| `easytier-core/src/peers/peer_manager.rs` | `add_client_tunnel_with_peer_id_hint` and `add_tunnel_as_server_with_origin` in `PeerConnectionAdmission` (`peer_manager.rs:1973`, `peer_manager.rs:2006`, `peer_manager.rs:2058`). Some same-network, Attached, and private-mode checks run after the handshake returns (`peer_manager.rs:382`, `peer_manager.rs:2119`, `peer_manager.rs:2138`) | Pass the admission checks that can run before Msg2 into the handshake, and recheck them after authentication. Limit candidate concurrency and lifetime, with each candidate holding its permit until commit or discard. Release temporarily reserved IDs on errors, timeouts, and cancellation (`peer_manager.rs:2052`) | 45–85 |
| `easytier-core/src/peers/conn/peer.rs` | `Peer::add_peer_conn` also rejects a mismatched identity or public key before it starts receiving packets (`peer.rs:193`, `peer.rs:211`, `peer.rs:226`) | Check role and public key without writing, then conditionally commit and install the session, register the identity, and start receiving. A failed commit must leave no new binding and keep the candidate out of the data path | 16–32 |
| `easytier-core/src/peers/foreign_network/mod.rs` | `ForeignNetworkManager::add_peer_conn` checks the allowlist, identity, connection count, and entry validity inside the foreign network entry (`foreign_network/mod.rs:1015`, `foreign_network/mod.rs:1024`, `foreign_network/mod.rs:1072`, `foreign_network/mod.rs:1119`, `foreign_network/mod.rs:1137`) | Add a read-only foreign-network authorization lookup and reuse `is_existing_credential_pubkey_trusted` (`foreign_network/mod.rs:1005`). Recheck authorization before commit in the correct foreign network entry. Coordinate registration and cleanup on failure so a stale candidate cannot be published after entry replacement | 25–50 |
| `easytier-core/src/peers/relay_peer_map.rs` | `ensure_session` and `handshake_session` can use a cache hit directly. `handshake_session_once` and `handle_relay_msg1` share the direct connection session store (`relay_peer_map.rs:303`, `relay_peer_map.rs:329`, `relay_peer_map.rs:381`, `relay_peer_map.rs:561`) | Retain IK and routing public key verification. Read and write the new tag and check the original binding, authorization, and version in both cache and handshake paths. Use the same conditional commit interface. Release queued data only after success and isolate late replies (`relay_peer_map.rs:490`, `relay_peer_map.rs:648`, `relay_peer_map.rs:686`) | 50–90 |
| `easytier-core/src/peers/context.rs` | `PeerContext::is_pubkey_trusted` combines node public keys with credentials. `is_pubkey_trusted_with_source` only checks the route table (`context.rs:681`, `context.rs:685`, `context.rs:956`, `context.rs:964`) | Add a narrow interface to check valid credentials only, combining same-network local issuance records with the `OspfCredential` source. Keep `OspfNode` distinct from issuance records. Reuse existing lookups and expiry checks | 10–25 |
| **Total** | **8 production files** | **Direct handshakes and shared session commits account for the two main changes** | **400–700** |

**Reuse.** `easytier-core/src/peers/route/peer_ospf_route.rs:1001` already distinguishes the two types of public key and filters expired authorizations. `easytier-core/src/peers/credential_manager.rs:583` already checks valid local credentials. Add the lookup to `context.rs` and keep OSPF distribution and the credential format intact. Both same-network and foreign-network connections eventually flow through `PeerMap::add_new_peer_conn` to `Peer::add_peer_conn` (`conn/peer_map.rs:75`, `foreign_network/client.rs:36`, `foreign_network/mod.rs:1134`). Under the breakdown above, `conn/peer_map.rs` and `foreign_network/client.rs` keep their existing call patterns. Snow and the data packet format also stay the same.

**Effort.** The message changes involve few fields, and Snow already provides the one-shot N encryption and decryption. More work goes into keeping candidates private until all checks succeed, limiting their resources, coordinating direct and relay tags, and testing interoperability in both directions. Changing protobuf and XX message handling alone cannot meet Section 4. The estimate may increase if implementation requires more changes to connection registration or cross-module synchronization.

**Separate design work.** Full arbitration of owner, state ID, and session ID, mutual proof of key possession for JOIN, a rewrite of relay recovery, OSPF route admission restructuring, AEAD and nonce lifecycle restructuring, and a complete half-open connection state machine can be designed separately. The checks in Section 4 for duplicate and late commits and bounded candidate lifetime are still required.

**Remaining risks.** `generation` still only selects a branch. Independent CREATE operations can both start at 1. Local revision checks cannot ensure agreement if the two endpoints commit different roots (`peer_session.rs:136`, `peer_session.rs:205`). After losing a send counter or receive window, authentication cannot prove that nonce use with the old root remains safe. If safe reuse is uncertain, stop reusing the root, authenticate again, and rotate the key. Resetting the counters alone is insufficient (`src/tunnel/secure_datagram.rs:314`, `src/tunnel/secure_datagram.rs:344`).

### 6.3 Estimated Test Size and Comparison with the Previous Design

**Estimate, before implementation or testing.** Reuse the existing in-memory tunnels, `NoiseTestPeer`, session store, and relay tests, grouped by scenario. The estimates count test code only. They exclude setting up cross-version environments, running tests, and reviewing the protocol.

| Test group | Reuse and coverage | Test lines |
| --- | --- | ---: |
| Fields and capabilities | `tests.rs:427`, `tests.rs:509`, `tests.rs:619`. Read encodings in both directions and cover missing fields, conflicts, lengths, and JOIN field rules | 45–80 |
| One-shot N | Unit tests near `peer_conn.rs:1685`. Round trips for CREATE and SYNC, wrong recipient key, context mismatches, and corrupted ciphertext | 65–115 |
| Candidate and original binding | `peer_session.rs:478`, `peer_session.rs:552`. Read-only preparation, refusal to fill in a missing binding, invalidation of unauthorized candidates, concurrent commits, and late results after eviction | 100–180 |
| Admission and resource cleanup | `peer_manager.rs:4422`, `foreign_network/mod.rs:1710`, `easytier/src/tests/credential_tests.rs:2695`. Multiple admins, revocation, foreign-network refusal, and permit release on timeout and cancellation | 70–130 |
| Cross-path downgrade protection | `relay_peer_map.rs:1003`, `relay_peer_map.rs:1027`. First upgrade, legacy IK, cached sessions, late replies, switching paths in both directions, and buffered packets | 85–155 |
| Legacy interoperability | `tests.rs:80`, `tests.rs:329`. Reuse handshake tests for the Section 5.3 matrix, reconnects without a hint, and endpoint role reversal. Also verify against an actual v2.6.4 build | 85–140 |
| **Total** | **Test code** | **450–800** |

**Source counts and estimates.** `git diff --shortstat 6022db72 22e534c6` shows that another implementation changed 28 files, adding 7,195 lines and removing 1,397, including tests. Option A is estimated at **850–1,500 lines** for production and test code combined. The smaller scope comes mainly from reusing XX, IK, the data layer, and existing authorization distribution, and omitting separate session protocol, recovery, and routing redesigns. The baselines, scopes, and counting methods differ, so these figures cannot establish an exact percentage reduction.

### 6.4 Implementation Order and Acceptance Gates

**Design recommendation.** Development and review can proceed in stages. Full protection must be in place when the updated capability is first advertised publicly. The stages add no configuration switches.

| Stage | Changes | Conditions for proceeding |
| --- | --- | --- |
| 1. Validate fields and encryption | Define the direct and relay fields, implement N encapsulation, encode its context, and validate field combinations. Test independently before advertising the updated capability | Legacy messages remain readable. N produces 80 bytes and both sides agree on the context. Wrong keys and corrupted ciphertext are rejected |
| 2. Validate shared session commits | Implement read-only snapshots, candidates, authorization lookup, original binding comparison, tags, conditional commit, and resource limits | Preparation leaves the store untouched. Authentication failure, timeouts, cancellation, and concurrent conflicts release resources. Stale results cannot replace new objects |
| 3. Connect the direct and relay paths together | Wire up XX timing on both sides, same-network and foreign-network admission, filter installation, and relay IK tagging and cache checks. Then advertise the updated capability | Both identities use three-message XX. The first upgrade rotates the root, switching either way preserves protection, and legacy requests cannot obtain the updated root |
| 4. Verify before release | Test interoperability with v2.6.4 in both directions, restarts, reconnects without a hint, revocation, and concurrent connections. Review the combination of XX and N independently | All Option A scenarios in Section 6.5 pass. The remaining legacy interoperability risk in Section 5.3 is documented |

**Smallest releasable unit.** The first two stages can be validated separately. On release, Msg2 encryption and original binding checks, admission and conditional commit after Msg3, shared tags across direct and relay paths, and isolation of stale results must all take effect together. Otherwise, the system may publish an unauthenticated candidate too soon or reuse old state through the other path.

### 6.5 Proposed Acceptance Scenarios (Pending Execution)

| Property to verify | Passing condition |
| --- | --- |
| First connection across admins | A issues the credential and B synchronizes the authorization. C connects directly to B on first contact without a preconfigured public key for B. Missing, expired, revoked, or wrong-network authorization prevents both candidate commit and delivery of an existing root |
| Shared handshake for both identities | Msg1 carries no secret proof for either admins or credential peers. Msg3 establishes identity using HMAC or valid credential authorization, respectively. The presence of a proof field alone grants no admin privileges |
| CREATE with an unknown identity | Even if C decrypts the candidate, B neither writes to the shared store nor installs a data session before authentication. On authentication failure, B destroys the candidate and the next CREATE generates an independent root |
| Candidate resource cleanup | At the concurrency limit, the system creates no additional candidates. A timeout, cancellation, rejection, commit conflict, or success releases the permit. Direct and relay lookups cannot see uncommitted candidates |
| Automatic protection and message count | No configuration is needed. Direct XX uses three messages. CREATE and SYNC carry only the 80-byte encrypted field in Msg2, and JOIN carries neither key field. Relay IK still uses two messages |
| Recipient key matches the original binding | Another admin holding the same secret or a peer with a different valid credential cannot obtain C's root with a different key. A missing historical binding cannot be filled in to allow SYNC. Discard the candidate if the Msg3 key differs from the one declared in Msg1 |
| Ciphertext is valid only in its handshake context | Decryption with the wrong private key, changing any bound field, or corrupting the AEAD tag fails. The endpoint does not install a root or fall back to the legacy protocol |
| Interoperability in both directions | Test v2.6.4 as both client and server and verify every field combination and tag state in Section 5.3 |
| Stale results cannot overwrite shared sessions | Aborted handshakes, duplicate first messages, concurrent direct and relay handshakes, and late responses cannot publish stale candidates or reset active sessions |
| Upgrade does not affect separate IDs | Two devices share a credential and only one upgrades. Its ID rotates the root and rejects the legacy protocol, while the other device continues to interoperate via the legacy protocol |
| Legacy relay does not set the tag | v2.6.4 first establishes relay and then uses a legacy direct XX handshake with the same ID and no hint. Legacy IK creates no updated tag, and the legacy session still supports SYNC |
| Distinguish rollback from reconnect | Reconnecting the same instance without a hint while the server retains the session takes legacy SYNC. After restarting with a fresh ID, the first connection uses CREATE and the old entry can be evicted independently |
| Consistent protection on both paths | Upgrade over a direct connection and switch to relay, then test the reverse. A stale cache cannot return the upgraded root. Missing proof or a handshake timeout never triggers downgrade |

**Separate passphrase management acceptance.** If the generation and validation improvements from Section 3.3 are implemented separately, verify that new secrets come from a secure random source, known weak values are rejected, and existing networks receive clear migration guidance. This work is outside Option A's estimate and release criteria.

# Each identity has its own bunker key

A bunker that serves several identities from one card has to tell which identity each request event is for, and of the `bunker://` URL a client sends back only the secret (once, in `connect`) and the bunker key's pubkey (in the `p` tag of every request event). So each identity gets its own bunker key, `bunker://` URL, state directory (secret, clients, pending requests) and admission, and the `p` tag names the identity. Tying the identity to the secret or to the client key instead would let an app that uses one client key for two identities reach only one of them.

## Considered Options

- **By the secret.** One bunker key for all identities and one secret per identity; `connect` ties the client key to the identity whose secret it presented. Rejected: the tie is per client key, so an app that uses one client key for two identities reaches only one of them. Every request also takes its identity from a record kept per client key, and a wrong or stale record serves the request with another identity's key. Today an admitted client that sends `connect` again gets `ack` before its secret is read, so with another identity's secret it would keep its first identity. With a bunker key per identity, the wrong bunker key cannot decrypt a request.
- **By the operator.** One bunker key and one secret; the operator ties each client key to an identity in `connection.authorized_clients` or when approving the client. Rejected: the same limit per client key, and a client admitted by the secret alone lands on a default identity until the operator moves it.

## Consequences

- To a client, each identity is an ordinary bunker with its own URL. nostrlib's `nip46.DynamicSigner` picks the identity the same way, by the pubkey in the `p` tag of the request.
- The identity that exists today keeps its bunker key and state directory, so its URL and its clients stay as they are.
- The relay subscription lists every identity's bunker key, and the bunker reads the `p` tag of each request event to hand it to its identity.
- A relay that asks for NIP-42 AUTH has to get it for each bunker key: on one connection if the relay accepts several authenticated keys, otherwise on a connection per bunker key.
- The identities share one card session, so the PIN is verified once per card.
- Someone reading a relay cannot tie the identities together by their bunker key. The relay operator can, where one connection subscribes for all of them.

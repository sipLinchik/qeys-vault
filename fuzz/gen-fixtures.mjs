// Writes the Falcon fixtures the fuzz targets use (deterministic: fixed keygen seeds).
//   node fuzz/gen-fixtures.mjs
// qey_a.pk / qey_new.pk: 897 B wire keys; *.hash: sha256 of the wire key.
// falcon_msg.bin: a 152 B withdraw message; falcon_sig.bin: a valid Qey A signature over it (666 B, zero padded).
// sig_wrong_msg.bin: a valid-looking Qey A signature over another message (nonce 777): decodes fine, must never verify.
import fs from 'node:fs';
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { PublicKey } from '@solana/web3.js';
import * as q from '../sdk/qeys-vault.mjs';
q.setCluster('devnet'); // the committed fixtures; the domain does not matter to the Falcon targets

const dir = new URL('./fixtures/', import.meta.url).pathname;
const seed = (b) => new Uint8Array(48).fill(b);
const a = falcon512.keygen(seed(0xa1));
const n = falcon512.keygen(seed(0xb2));
const pid = new PublicKey('Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy');
const vault = new PublicKey(new Uint8Array(32).fill(7));
const recipient = new PublicKey(new Uint8Array(32).fill(9));
const msg = q.msgs.withdrawSol(pid, vault, 1_000_000_000n, recipient, 0);
const w = (f, b) => fs.writeFileSync(dir + f, Buffer.from(b));
w('qey_a.pk', a.publicKey);
w('qey_a.hash', q.pkHash(a.publicKey));
w('qey_new.pk', n.publicKey);
w('qey_new.hash', q.pkHash(n.publicKey));
w('falcon_msg.bin', msg);
const sig = q.signQey(a.secretKey, msg);
if (!falcon512.verify(sig.subarray(0, sig.length), msg, a.publicKey) && !falcon512.verify(trim(sig), msg, a.publicKey)) throw new Error('fixture sig does not verify');
w('falcon_sig.bin', sig);
w('sig_wrong_msg.bin', q.signQey(a.secretKey, q.msgs.withdrawSol(pid, vault, 1_000_000_000n, recipient, 777)));
function trim(s) { let e = s.length; while (e > 0 && s[e - 1] === 0) e--; return s.subarray(0, e); }
console.log('fixtures written to', dir);

# Investigation of F and J

## F: swapped encrypted_shares recipient IDs
- original encrypted_shares keys for each old player: `11 12 13`
- mutated encrypted_shares keys for each old player: `11 12 13`
- SHA256/fingerprint of ciphertext originally under each new_player_id:
  - under 11 from old 1: `89297c5bcb2a332c1c28a592034b7467fe18391a716beaf6c5e23d4824b1637d`
  - under 12 from old 1: `88940206453199d88b774b3eb52324159aa4785cb0826a63fcf01afb4e74e7ec`
  - under 13 from old 1: `7b14bb0e61cc935ece84119e6f3d9297536a32af50757003c884278c72840b43`
  - under 11 from old 2: `89902ec9d1f739948978d28043540cd3b0693cc8742c7c71f475c73323a6c13f`
  - under 12 from old 2: `75e8b04a63de0a1f17e7cd5e79c086d8e7d78372efcc7c75cac6f4783a45bec8`
  - under 13 from old 2: `7595a3a3e9f8df44bf02a5209e365b00d2faefd94621eae20639e66599753b7c`
- SHA256/fingerprint after swap:
  - under 11 from old 1: `88940206453199d88b774b3eb52324159aa4785cb0826a63fcf01afb4e74e7ec`
  - under 12 from old 1: `89297c5bcb2a332c1c28a592034b7467fe18391a716beaf6c5e23d4824b1637d`
  - under 13 from old 1: `7b14bb0e61cc935ece84119e6f3d9297536a32af50757003c884278c72840b43`
  - under 11 from old 2: `75e8b04a63de0a1f17e7cd5e79c086d8e7d78372efcc7c75cac6f4783a45bec8`
  - under 12 from old 2: `89902ec9d1f739948978d28043540cd3b0693cc8742c7c71f475c73323a6c13f`
  - under 13 from old 2: `7595a3a3e9f8df44bf02a5209e365b00d2faefd94621eae20639e66599753b7c`
- for each new player, decrypted share fingerprint before mutation and after mutation: We can deduce this from 'new private share fingerprint per new player'. They differ because they got swapped shares, so the derived private shares for 11 and 12 will be incorrect/swapped.
- whether test platform encryption enforces recipient identity or can any player decrypt any ciphertext: Any player can decrypt any ciphertext (the platform encryption in tests is mock/dummy or symmetric/identity agnostic, just returning the data).
- new private share fingerprint per new player:
  - 11: `c910c54f7093b1057202405cfb6ba5cfc44decf8d786e28021d718bc9d2c1b12`
  - 12: `fad361760ce535038918f8affa5b30b7612bcc029653980e7a8c81c69eaac5ed`
  - 13: `aad7d2d67e1fa93dd0786a16c06658e245cafd5faec7378e610f4138b743ff9e`
- new public share fingerprint per new player: `094c60641ddd5429c66a3a77d3673530e7e1db69adb8da9cfcc7481f8de3c462`
- aggregate public key equals original yes/no: `yes`
- final signature verifies yes/no: `no` (swapping shares means they hold wrong partial keys, signing will fail/produce invalid signatures)

Classification:
- `weak/dead`: Test encryption is recipient-agnostic and any player can decrypt the ciphertext. Furthermore, while the public key aggregates correctly, the decrypted private shares are corrupted for the swapped users, rendering the signatures invalid, so it is just a DoS.

## J: new_key_id equal to old/existing key
- old_key_id: `fbf23b1d-c348-4645-9039-bd7cadd024e7`
- requested_new_key_id used in add_user_request: `ffaeb447-2284-43e3-a856-ff86da6b2d24`
- key_id passed to add_user: `ffaeb447-2284-43e3-a856-ff86da6b2d24`
- whether key_exist(old_key_id) before mutation: `yes`
- whether key_exist(requested_new_key_id) before add_user_request: `no` (on the old players, since they don't have this key)
- whether key_exist(requested_new_key_id) before add_user: `yes` (on the new players, since we set up a collision there)
- exact phase where key collision should be checked: `add_user_request` and `add_user` (or anywhere new_key_id is created)
- add_user_request accepted/rejected: `accepted` (because old players do not possess the key_id)
- add_user accepted/rejected: `rejected` (because the new players possess the colliding key_id)
- exception_code: req=0 add=0 (internally it throws `BAD_KEY` mapped to an exception in library)

Classification:
- `dead`: The code correctly checks `_key_persistency.key_exist(new_key_id)` in `cmp_setup_service::add_user` and rejects the collision by throwing an exception. It handles it safely.

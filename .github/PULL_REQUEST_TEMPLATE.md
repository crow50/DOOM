## What and why

## Checks
- [ ] I ran `make test` locally.
- [ ] If this changes Compose, the Makefile, images or secrets: I ran the clean rebuild (`make clean`, `make init`, `make up`, `make upgrade`) on a fresh clone or a throwaway machine, not on a host that runs a live stack, and summarise the result here. (Not needed for other changes; CI is the record of a clean run.)
- [ ] THREAT-MODEL, SECURITY or DECISIONS updated if a control, threat or tradeoff changed
- [ ] Any control not yet built is marked Planned
- [ ] No secrets, personal data or real hostnames in the diff

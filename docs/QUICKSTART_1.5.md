# NIGHTHAWK 1.5 quickstart

The existing two-IP reconnaissance command remains:

~~~bash
nighthawk <KALI_IPV4> <TARGET_IPV4>
~~~

After target SSH access is already configured, run read-only host inventory:

Linux:
~~~bash
nighthawk host-audit --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --kali-ip <KALI_IPV4> --target-user <TARGET_USER> --os linux --approve
~~~

Windows: use the same command with `--os windows`.

Record a manual exploit-stage approval after reviewing a candidate and its evidence:

~~~bash
nighthawk manual-approval --case runs/<case-id> --scope runs/<case-id>/scope.yaml \
  --stage exploit --decision approve --candidate-id C001 --evidence E001 \
  --reason "Reviewed candidate and evidence."
~~~

Approvals require an exact typed confirmation phrase. A denial requires no confirmation. Out-of-scope targets are blocked. Check the decision chain and report:

~~~bash
nighthawk manual-decisions --case runs/<case-id>
nighthawk report --case runs/<case-id>
~~~

See [AUTHORIZATION_1.5.md](AUTHORIZATION_1.5.md) for prerequisites and limitations.

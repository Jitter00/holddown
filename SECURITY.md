# Security policy

Holddown is a proof of concept. There are no supported versions yet: fixes go into `main`
and the next release, on a best-effort basis.

## What counts as a vulnerability

Holddown exists to stop an AI agent from changing a network device in ways its policy does
not allow. Please report anything that lets an agent, acting only through the Holddown proxy:

- commit a change to a production device without the dry run, rollback timer, check or
  approval the policy requires;
- commit a change that the policy denies outright, such as one that cuts management access;
- run a command other than the ones the policy allows;
- have an approval accepted that was not signed by an allowed signer, or reuse an approval
  for a different change, request or session;
- alter or suppress entries in the audit log.

Ways to make Holddown classify a change wrongly (for example a diff that hides a routing
change from the classifier) are in scope.

## What does not

These are documented limits, not vulnerabilities (see "Limits" in the README and
[THREAT_MODEL.md](THREAT_MODEL.md)):

- anything that needs the agent to already hold device credentials, a shell on the host
  that runs Holddown, or write access to its policy, signers or state;
- running Holddown on the same machine and as the same user as the agent, where it is
  advisory by design;
- an approver approving a harmful change, or the outage an approved change causes before it
  is rolled back;
- vulnerabilities in the upstream MCP server or in the devices themselves. Report those to
  their maintainers.

## Reporting

Use GitHub's private vulnerability reporting: on the repository's **Security** tab, choose
**Report a vulnerability**. Please do not open a public issue for something that lets an
agent get around the rules.

Include the Holddown version or commit, the upstream MCP server and its version, the policy
in use, and the sequence of tool calls that shows the problem.

You can expect an acknowledgement within a week. This is a small project without a formal
disclosure programme or bounty; credit is given in the release notes unless you prefer
otherwise.

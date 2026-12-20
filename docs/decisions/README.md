# Decision records

Short records of decisions that shape the project. Agents and humans follow
them; changing one requires a new record or an addendum (never silent edits).

Format: `NNNN-short-title.md` with the sections Status, Context, Decision,
Consequences.

| No.  | Title                                                                                                    | Status   |
| ---- | -------------------------------------------------------------------------------------------------------- | -------- |
| 0001 | [Tech stack](0001-tech-stack.md)                                                                         | Accepted |
| 0002 | [Executor holds all credentials](0002-executor-holds-credentials.md)                                     | Accepted |
| 0003 | [Plugin model with capabilities](0003-plugin-model.md)                                                   | Accepted |
| 0004 | [Supply-chain hardening](0004-supply-chain.md)                                                           | Accepted |
| 0005 | [Database: SQLite first, PostgreSQL later](0005-database.md)                                             | Accepted |
| 0006 | [Plugin forms: credentialRef instead of secret fields](0006-plugin-forms-credentialref.md)               | Accepted |
| 0007 | [Local development and configuration](0007-local-development-and-configuration.md)                       | Accepted |
| 0008 | [Executor serves mutual TLS only](0008-executor-mtls-only.md)                                            | Accepted |
| 0009 | [Executor action registry, authorisation and confirmation tokens](0009-executor-action-authorisation.md) | Accepted |
| 0010 | [Authentication: local accounts, sessions and TOTP](0010-authentication.md)                              | Accepted |
| 0011 | [Executor streaming actions and Docker container control](0011-executor-streaming-actions.md)            | Accepted |
| 0012 | [Audit log for all state-changing actions](0012-audit.md)                                                | Accepted |
| 0013 | [Host agent: enrolment, agent listener and fixed host actions](0013-host-agent.md)                       | Accepted |
| 0014 | [Docker Compose deployment for homelabs](0014-compose-deployment.md)                                     | Accepted |
| 0015 | [Kubernetes access: standard library client and JSON-only kubeconfig](0015-kubernetes-access.md)         | Accepted |
| 0016 | [Kubernetes mutations and pod log streaming](0016-kubernetes-mutations-and-log-streaming.md)             | Accepted |

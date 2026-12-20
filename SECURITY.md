# Security reporting

Please report a vulnerability in DarkMatter privately through the repository's security advisory channel. Include the affected version, a minimal reproduction, and the observed impact. Do not post customer evidence, credentials, command keys, or sensitive target configuration in a public issue. Maintainers should acknowledge the report, reproduce it on a contained fixture, prepare a fix and regression test, and coordinate a release note with the reporter.

DarkMatter's default demo has no network or device I/O. External adapters are separate packages and can have their own transport permissions. Review an adapter and its declared capabilities before installing it for a sensitive engineering environment.

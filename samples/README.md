# Local demo samples

Files in this directory are local-only and ignored by Git by default because a
binary must not be redistributed without known provenance and permission.

For a public repository, use one of these options:

1. Generate EICAR only inside a temporary directory through the existing tests.
2. Build a harmless PE from source that is included in the repository under a
   compatible license.
3. Ask users to select their own local file.

Never commit a real malware sample, a password-protected MalwareBazaar archive,
or a third-party executable whose redistribution terms are unclear.

# Why FerriLint prohibits Linux-distribution packaging

FerriLint is now distributed under the **FerriLint Source-Available Licence
1.0**. Individuals may use, modify, and redistribute it, including building
and running it on Linux. Linux distributions, however, may not package,
bundle, or redistribute FerriLint or derivative works without the copyright
holder's prior written permission.

This is deliberately **not** an open-source licence. A licence that excludes
a class of distributors does not satisfy the usual open-source requirement
that software be available without discrimination against persons, groups, or
fields of endeavour.

## The reason

FerriLint was created as an independent, pure-Rust auditing tool for RPM
specifications, packages, CPIO payloads, and ELF hardening. It was originally
released under the MIT Licence and made available through Fedora's Copr
service.

The author reports that, after FerriLint appeared, Fedora packagers and
maintainers banned him from Fedora and Copr, officially invoking the code of
conduct. Because Copr access depends on a Fedora login, that ban also prevents
him from logging in to maintain packages that remain hosted under his Copr
account.

From the author's perspective, the practical result is loss of control over
his own work: packages can remain available through infrastructure controlled
by Fedora while their author is excluded from maintaining, correcting, or
withdrawing them. He regards that as expropriation in effect, whatever the
formal legal characterization may be. He also believes the dispute was driven
less by conduct than by institutional turf protection and resistance to an
independent tool entering an established packaging workflow.

The licensing change is the author's response. Linux distributions are not
entitled to benefit from packaging and redistributing his future work while
excluding him from the infrastructure through which that work was previously
published. Individual users are not the target of the restriction and remain
free to obtain, build, use, modify, and redistribute FerriLint outside
Linux-distribution channels, subject to the licence terms.

## Scope and prior releases

This licence applies to copies of FerriLint distributed under it from this
change onward. It does not retroactively revoke rights already granted under
the MIT Licence for earlier copies. Anyone relying on an earlier MIT-licensed
copy should retain the licence notice that accompanied that copy.

The restriction covers FerriLint itself, not reports or other output produced
by running it.

Written permission may be requested from the copyright holder. No permission
is granted merely because a distribution previously hosted FerriLint, because
a package remains visible in Copr, or because an earlier version was available
under the MIT Licence.

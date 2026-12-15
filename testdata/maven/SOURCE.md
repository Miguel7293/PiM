# Java fixtures

`pom.xml` here and `../gradle/` are small hand-written projects, not real
applications. They exercise properties, `dependencyManagement`, an imported
BOM, an unresolved `<parent>`, a version range, a test-scoped dependency and
the `spring-boot-maven-plugin` entrypoint.

`osv.json` is a hand-written mini mirror in the OSV schema (a JSON array of
records) with a few well-known Maven advisories, Log4Shell included. Ranges
follow the published advisories but are trimmed to what the tests need; do not
use it as a vulnerability source.

## What the pom parser does not resolve

The parser reads only the pom itself. It does not fetch the `<parent>` pom,
imported BOMs (`<scope>import</scope>`), properties defined outside the pom,
or transitive dependencies: all of these need the network or the local Maven
repository. Dependencies whose version comes from there keep their declared
version (empty or `${...}`), carry `version_gap = version managed outside this
pom`, and are reported by osint as gaps instead of being matched. Use a Gradle
`gradle.lockfile` (or a resolved dependency list) when exact versions matter.

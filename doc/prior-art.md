# Prior art

This page compares license-classification with the existing tools that classify licenses, and lists what it reuses
from them. The [README](../README.md#why-a-new-tool) gives the short version.

## The requirements

license-classification was written for an organization that distributes source code to recipients who apply their
own license policies. That use needs five things at once:

1. The license that one snapshot declares, read from its own files, its license files, README, and package manifests,
   rather than from the metadata of a package registry.
2. For each question asked of a license, an ordered list of published authorities pinned by version, with the source
   and version behind every answer recorded.
3. The decisions of a ruleset's owner confined to the gaps that the authorities leave, and checked to stay there.
4. One evidence file reinterpreted under many rulesets, one per recipient's policy, with byte-identical results.
5. An incomplete result stated as a list of open questions rather than guessed, from a command that runs in a CI job
   without a server to operate and without credentials.

Existing tools do much of this well, and license-classification reuses much of their work, but none of them meets all
five requirements.

## Existing tools

**[OSS Review Toolkit (ORT)](https://oss-review-toolkit.org/)** is the closest prior art. Its
[license classifications](https://oss-review-toolkit.org/ort/docs/configuration/license-classifications) are a
user-defined set of categories with licenses assigned to them, and its documentation states that "ORT does not
enforce any semantics on categories". Its example classification is based on ScanCode's categorization, so it reflects
one authority, and the file has no place for several sources, their precedence, or their versions. Policy is written
as [evaluator rules](https://oss-review-toolkit.org/ort/docs/configuration/evaluator-rules) in a Kotlin-based DSL, so
an ordered walk over authorities with gap-only defaults would be a program, not data that a legal reviewer can read
and that a validator can check. ORT's
[package curations](https://oss-review-toolkit.org/ort/docs/configuration/package-curations) set a concluded license
that overrides the license findings, which is the opposite of a default that may only fill a gap.

**[Dependency-Track](https://docs.dependencytrack.org/usage/policy-compliance/)** evaluates policies over the
components of an SBOM. It comes with pre-configured license groups, such as Copyleft, that users can change, and its
[condition expressions](https://dependencytrack.github.io/docs/next/reference/policies/condition-expressions/) test
SPDX expressions against lists of licenses. It works from the license data of components rather than from the files
of a source tree, and its groups are lists without a source or a version behind each entry.

**[SonarQube](https://docs.sonarsource.com/sonarqube-server/2025.4/advanced-security/managing-license-profiles-and-policies)**
gives each license "a category determined by Sonar based on Blue Oak Council's categorization of licenses". That is
one authority with no fallback, and its default policies do not apply to uncategorized licenses.

**[Syft](https://oss.anchore.com/docs/guides/license/)** and
**[Trivy](https://trivy.dev/latest/docs/scanner/license/)** generate SBOMs and report the licenses of the packages
that package managers install, from those packages' metadata. Trivy can also search files for license text with
`--license-full`, and it sorts licenses into the fixed categories of the Google license classification, such as
forbidden, restricted, reciprocal, and notice. In both, the classification is fixed rather than a ruleset, and it
records no source or version behind each answer.

**[FOSSology](https://fossology.github.io/)** scans source for licenses, copyrights, and export-control notices, and
it is built around a database and a web interface that provide a compliance workflow. It is a server application,
not a command whose result is computed in a CI job from published authorities.

**[ClearlyDefined](https://github.com/clearlydefined/clearlydefined/blob/master/docs/clearly.md)** publishes license
data for package releases: the declared license, and the licenses discovered in the files of each facet, such as
core, dev, docs, examples, and tests. It does not classify licenses as copyleft or apply a policy.

## What license-classification reuses

- **Detection.** [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) and
  [licensee](https://github.com/licensee/licensee) read the license texts. The evidence records their output, and the
  tool adds no detection of its own.
- **Expressions.** Licenses are SPDX license expressions, parsed with AboutCode's
  [license-expression](https://github.com/aboutcode-org/license-expression) library, and the `AND`, `OR`, and `WITH`
  operators of the SPDX expression grammar carry the combination rules.
- **Terms.** Declared and concluded licenses mean what they mean in SPDX 3.0, whose relationship types include
  [`hasDeclaredLicense` and `hasConcludedLicense`](https://github.com/spdx/spdx-3-model/blob/main/model/Core/Vocabularies/RelationshipType.md),
  and in [CycloneDX](https://cyclonedx.org/use-cases/open-source-licensing), where declared licenses "refer to the
  initial intention of the software authors" and concluded licenses "are the result of a comprehensive analysis of
  the project's codebase".
- **The walk.** Each question is answered with the first-applicable combining algorithm of
  [XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html): the first source that applies
  decides, and a source with no entry for a license is not applicable. XACML combines only permit and deny decisions,
  so the classes and their ranking are defined by each ruleset; the tool borrows the algorithm and its terms, not the
  policy language.
- **Declared and discovered.** As in ClearlyDefined, the declared license is kept apart from the licenses discovered
  in the rest of the tree. The tool concludes the declared license alone and does not read the rest of the tree.
- **Roles.** The roles follow the reasons of ORT's
  [path excludes](https://github.com/oss-review-toolkit/ort/blob/main/model/src/main/kotlin/config/PathExcludeReason.kt),
  as the table in [evidence.md](evidence.md#roles) shows, and they resemble ClearlyDefined's facets.
- **Classification.** Under the reference ruleset, every class comes from the published data of OSI, the FSF, Fedora,
  the Blue Oak Council, OSADL, and ScanCode, read as they publish it.

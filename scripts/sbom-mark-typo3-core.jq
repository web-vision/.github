# sbom-mark-typo3-core.jq — label components a TYPO3 extension gets only through the TYPO3 core.
#
#   jq -f sbom-mark-typo3-core.jq <bom.cdx.json>
#
# To build an extension's SBOM the generator installs a TYPO3 core next to it. The core and
# everything only the core needs are platform, installed and patched by the site, not shipped by
# the extension. This filter labels those components so Dependency-Track can tell them apart:
#
#   * every typo3/cms-* package, and
#   * every component that is reachable from the BOM's root ONLY through a typo3/cms-* package.
#
# A component the extension reaches on its own (its requirements and their dependencies) stays
# unlabelled, even when the core needs it too: a vulnerability there is the extension's concern.
#
# Label: CycloneDX property `sbom:provided-by` = `typo3-core`. Dependency-Track stores it as
# property group "sbom", name "provided-by"; the vulnerability policy matches on that.
#
# A BOM without a dependency graph is returned unchanged. Every component would look unreachable
# and be labelled - an unlabelled finding is a false alarm, a wrongly labelled one a missed one.

def is_core: .group == "typo3" and (.name | startswith("cms-"));

.metadata.component["bom-ref"] as $root
| if $root == null or ([.dependencies[]? | select(.ref == $root)] | length) == 0 then .
  else
    ([.components[] | select(is_core) | {key: .["bom-ref"], value: true}] | from_entries) as $core
    | ([.dependencies[] | {key: .ref, value: (.dependsOn // [])}] | from_entries) as $edges
    # Breadth-first walk from the root that never enters a core package.
    | def reach($frontier; $seen):
        if ($frontier | length) == 0 then $seen
        else
          ([$frontier[] | ($edges[.] // [])[] | select(($core[.] or $seen[.]) | not)] | unique) as $next
          | reach($next; $seen + ([$next[] | {key: ., value: true}] | from_entries))
        end;
      reach([$root]; {($root): true}) as $own
    | .components |= map(
        if $own[.["bom-ref"]] then .
        else .properties = ((.properties // []) + [{name: "sbom:provided-by", value: "typo3-core"}])
        end)
  end

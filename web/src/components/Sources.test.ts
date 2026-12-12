import { describe, expect, it } from "vitest";
import type { JobSource, SourceOrigin } from "../lib/types";
import { addPath, pathState } from "./FileBrowser";
import { completeness, entryOf, groupSources } from "./Sources";
import { expectedStackParts, legacyBuildContexts, pruneFollow, replaceBuildContexts } from "./Docker";
import { stepOfField } from "../pages/JobWizard";

const s = (path: string, origin?: SourceOrigin, recursive = true, entry?: "file" | "dir"): JobSource => ({
  path, recursive, critical: true, follow_symlinks: false, one_filesystem: false, missing_policy: "fail", excludes: [], origin, entry,
});
const o = (role: SourceOrigin["role"], extra: Partial<SourceOrigin> = {}): SourceOrigin => ({ kind: "docker", role, ...extra });

describe("logical source groups", () => {
  const sources = [
    s("/etc/hosts", undefined, false, "file"),
    s("/srv/stacks/projects/portal/compose.yml", o("compose_file", { project: "portal" }), false),
    s("/var/lib/srv/stacks/volumes/portal_data/_data", o("volume", { project: "portal", service: "bind", volume: "portal_data" })),
    s("/srv/stacks/secrets/portal", o("secret", { project: "portal" })),
    s("/srv/redis", o("bind", { container: "redis" })),
    s("/etc/myapp"),
  ];
  const groups = groupSources(sources);

  it("shows stacks and containers as one object each, manual paths separately", () => {
    expect(groups.map((g) => `${g.kind}:${g.name}`)).toEqual(["stack:portal", "container:redis", "manual:/etc/hosts", "manual:/etc/myapp"]);
    const portal = groups[0]!;
    expect(portal.items.map((i) => i.part).sort()).toEqual(["compose_file", "secret", "volume"]);
    expect(portal.items.find((i) => i.part === "volume")!.container).toBe("bind");
  });

  it("tells files from directories", () => {
    expect(entryOf(sources[0]!)).toBe("file");
    expect(entryOf(sources[5]!)).toBe("dir");
    expect(entryOf(s("/x", undefined, false), { "/x": "dir" })).toBe("dir");
    expect(entryOf(s("/y", undefined, false))).toBe("path");
  });

  it("reports whether a stack is complete", () => {
    const portal = groups[0]!;
    expect(completeness(portal, { portal: ["/srv/stacks/projects/portal/compose.yml", "/srv/stacks/secrets/portal"] })).toEqual({ have: 2, total: 2 });
    expect(completeness(portal, { portal: ["/srv/stacks/projects/portal/compose.yml", "/srv/stacks/config/portal"] })).toEqual({ have: 1, total: 2 });
    expect(completeness(groups[1]!, {})).toBeNull();
    // Parts inside a selected folder or in another group count as present.
    expect(completeness(portal, { portal: ["/srv/stacks/projects/portal/compose.yml", "/etc/myapp/main.cf", "/srv/redis"] }, sources)).toEqual({ have: 3, total: 3 });
  });
});

describe("file tree selection", () => {
  const sources = [s("/srv/stacks/config"), s("/srv/stacks/projects/portal")];
  it("marks ancestors as partly selected and descendants as included", () => {
    expect(pathState(sources, "/srv/stacks").state).toBe("some");
    expect(pathState(sources, "/srv/stacks/projects").state).toBe("some");
    expect(pathState(sources, "/srv/stacks/config").state).toBe("all");
    expect(pathState(sources, "/srv/stacks/config/app.yml")).toEqual({ state: "all", coveredBy: "/srv/stacks/config" });
    expect(pathState(sources, "/srv/stacks/build").state).toBe("none");
  });
  it("selecting a folder replaces manual paths below it but keeps Docker ones", () => {
    const withDocker = [...sources, s("/srv/stacks/projects/queue/compose.yml", o("compose_file", { project: "queue" }), false)];
    const next = addPath(withDocker, "/srv/stacks/projects", true);
    expect(next.map((x) => x.path).sort()).toEqual(["/srv/stacks/config", "/srv/stacks/projects", "/srv/stacks/projects/queue/compose.yml"]);
    expect(next.find((x) => x.path === "/srv/stacks/projects")!.entry).toBe("dir");
  });
});

describe("job editor error overview", () => {
  it("maps validation fields to their section", () => {
    expect(stepOfField("name")).toBe("general");
    expect(stepOfField("sources.3.excludes")).toBe("sources");
    expect(stepOfField("artifacts.0.command")).toBe("options");
    expect(stepOfField("schedule")).toBe("schedule");
    expect(stepOfField("consistency")).toBe("options");
    expect(stepOfField("sla_hours")).toBe("options");
  });
});

describe("followed stacks", () => {
  const scan = {
    available: true, version: "", warnings: [], volumes: [],
    containers: [
      { id: "1", name: "web-app", project: "web", service: "app", image: "app", state: "running",
        mounts: [{ type: "bind", source: "/srv/web/data", destination: "/data" }] },
      { id: "2", name: "web-cache", project: "web", service: "cache", image: "redis:7", state: "running",
        mounts: [{ type: "bind", source: "/srv/web/cache", destination: "/data" }] },
    ],
    projects: [{ project: "web", config_files: ["/srv/web/compose.yml"], env_files: [], secrets: [], configs: [], profile_paths: [],
      build_contexts: [{ service: "app", context: "/srv/web/build", dockerfile: "/srv/web/build/Dockerfile" }] }],
  } as unknown as Parameters<typeof expectedStackParts>[0];
  const hints = { "web-cache": ["cache"] };
  const complete = [s("/srv/web/compose.yml", o("compose_file", { project: "web" }), false),
    s("/srv/web/data", o("bind", { project: "web", service: "app" })),
    s("/srv/web/build/Dockerfile", o("dockerfile", { project: "web", service: "app" }), false)];

  it("expects the Dockerfile of a build, not its context, and leaves caches out", () => {
    expect(expectedStackParts(scan, hints).web!.sort()).toEqual(["/srv/web/build/Dockerfile", "/srv/web/compose.yml", "/srv/web/data"]);
  });

  it("follows a stack only while it is complete", () => {
    const expected = expectedStackParts(scan, hints);
    const follow = [{ project: "web", skip_caches: true }];
    expect(pruneFollow(follow, complete, complete, expected)).toEqual(follow);
    // Taking a part away ends following.
    expect(pruneFollow(follow, complete, complete.slice(0, 2), expected)).toEqual([]);
    // Parts the stack gained since saving do not end it (not in the sources).
    const grown = { web: [...expected.web!, "/srv/web/new"] };
    expect(pruneFollow(follow, complete, [...complete, s("/etc/hosts", undefined, false)], grown)).toEqual(follow);
    // Without a scan: removing a part of the stack ends it, too.
    expect(pruneFollow(follow, complete, complete.slice(1), {})).toEqual([]);
    expect(pruneFollow(follow, complete, [], {})).toEqual([]);
  });

  it("replaces saved build contexts by their Dockerfile", () => {
    const old = [s("/srv/web/build", o("build", { project: "web", service: "app" })), s("/etc/hosts", undefined, false)];
    expect(legacyBuildContexts(old, scan)).toHaveLength(1);
    const next = replaceBuildContexts(old, scan);
    expect(next.map((x) => `${x.path}:${x.origin?.role ?? ""}:${x.recursive}`)).toEqual(["/srv/web/build/Dockerfile:dockerfile:false", "/etc/hosts::false"]);
  });
});

# Structural checks of the GitHub workflow files. Parsed with Ruby's YAML
# (stdlib); no network access. Usage: ruby workflow_checks.rb REPO_ROOT
require "yaml"
require "fileutils"

root = ARGV.fetch(0)
$pass = 0
$fail = 0

def check(name, ok, detail = nil)
  if ok
    $pass += 1
    puts "  ok   #{name}"
  else
    $fail += 1
    puts "  FAIL #{name}#{detail ? " (#{detail})" : ""}"
  end
end

def load_yaml(path)
  YAML.safe_load(File.read(path), aliases: false)
rescue StandardError => e
  check("YAML parses: #{File.basename(path)}", false, e.message)
  nil
end

def steps_of(wf)
  (wf["jobs"] || {}).flat_map { |jn, j| (j["steps"] || []).map { |s| [jn, s] } }
end

# The only jobs allowed any write scope, and exactly which permissions each gets.
ALLOWED_WRITE = {
  ["release.yml", "release"] => { "contents" => "write" },
  ["release.yml", "attest"] => { "contents" => "read", "id-token" => "write", "attestations" => "write" },
  ["ci.yml", "audit-alert"] => { "issues" => "write" },
}.freeze

toolchain_file = File.join(root, "rust-toolchain.toml")
pinned_rust = File.exist?(toolchain_file) ? File.read(toolchain_file)[/^channel\s*=\s*"([^"]+)"/, 1] : nil
check("rust-toolchain.toml pins an exact x.y.z channel", pinned_rust.to_s =~ /\A\d+\.\d+\.\d+\z/, pinned_rust.inspect)

wf_dir = File.join(root, ".github", "workflows")
files = Dir.glob(File.join(wf_dir, "*.{yml,yaml}")).sort
check("workflow files found", !files.empty?)
docs = {}
files.each do |f|
  d = load_yaml(f)
  next unless d
  docs[File.basename(f)] = d
  check("YAML parses: #{File.basename(f)}", d.is_a?(Hash))
end
dep_path = File.join(root, ".github", "dependabot.yml")
dep = load_yaml(dep_path)
check("YAML parses: dependabot.yml", dep.is_a?(Hash))

# --- every workflow ---------------------------------------------------------
docs.each do |name, wf|
  steps_of(wf).each do |jn, s|
    if s["uses"]
      u = s["uses"]
      next if u.start_with?("./")
      check("#{name}/#{jn}: '#{u[0, 40]}' pinned to a 40-hex commit SHA", u =~ /\A[^@]+@[0-9a-f]{40}\z/)
    end
    if s["run"]
      check("#{name}/#{jn}: run block has no ${{ }} interpolation", !s["run"].include?("${{"),
            s["run"].lines.grep(/\$\{\{/).first.to_s.strip)
    end
    if s["uses"].to_s.start_with?("actions/checkout@")
      pc = (s["with"] || {})["persist-credentials"]
      check("#{name}/#{jn}: checkout sets persist-credentials: false", pc == false)
    end
  end
  perms = wf["permissions"]
  check("#{name}: top-level permissions present and read-only",
        perms.is_a?(Hash) && perms["contents"] == "read" && perms.values.none? { |v| v == "write" })
  (wf["jobs"] || {}).each do |jn, j|
    jp = j["permissions"]
    if jp.is_a?(Hash) && jp.values.include?("write")
      check("#{name}/#{jn}: write permission only on an allow-listed job with its exact scope",
            ALLOWED_WRITE[[name, jn]] == jp, jp.inspect)
    end
  end
end
docs.each do |name, wf|
  (wf["jobs"] || {}).each do |jn, j|
    labels = [j["runs-on"]].flatten.map(&:to_s)
    labels += Array(j.dig("strategy", "matrix", "include")).map { |m| m["os"].to_s }.reject(&:empty?)
    check("#{name}/#{jn}: runner images pinned (no *-latest)", labels.none? { |l| l.include?("-latest") }, labels.inspect)
  end
  tc = steps_of(wf).select { |_, s| s["uses"].to_s.start_with?("dtolnay/rust-toolchain@") }
  tc.each do |jn, s|
    check("#{name}/#{jn}: rust-toolchain installs the rust-toolchain.toml version",
          pinned_rust && (s["with"] || {})["toolchain"].to_s == pinned_rust, (s["with"] || {})["toolchain"].inspect)
  end
  %w[id-token attestations].each do |perm|
    (wf["jobs"] || {}).each do |jn, j|
      next unless j["permissions"].is_a?(Hash) && j["permissions"].key?(perm)
      check("#{name}/#{jn}: #{perm} permission only on release.yml/attest", name == "release.yml" && jn == "attest")
    end
  end
end
all_text = files.map { |f| File.read(f) }.join("\n")
check("no tag-pinned @v/@stable/@main uses remain",
      all_text.lines.grep(/^\s*-?\s*uses:\s*\S+@(v\d|stable|main|master)/).empty?)
check("no github.event/head_ref data in run blocks",
      docs.values.flat_map { |w| steps_of(w).map { |_, s| s["run"].to_s } }.none? { |r| r =~ /github\.(event|head_ref|ref_name)/ })

# --- release.yml ------------------------------------------------------------
rel = docs["release.yml"]
if rel
  on = rel["on"] || rel[true]
  tags = on["push"]["tags"]
  check("release trigger is a single strict-ish v-semver glob", tags == ["v[0-9]+.[0-9]+.[0-9]+*"], tags.inspect)
  check("release trigger no longer matches bare numbers or v*", !tags.include?("v*") && !tags.include?("[0-9]+.*"))
  check("release.yml top-level permissions is exactly contents: read", rel["permissions"] == { "contents" => "read" })
  jobs = rel["jobs"]
  check("verify job exists", jobs.key?("verify"))
  %w[build release update-homebrew].each do |j|
    n = Array(jobs[j]["needs"])
    check("#{j} needs verify", n.include?("verify"), n.inspect)
  end
  check("release job has contents: write", jobs["release"]["permissions"] == { "contents" => "write" })
  others = jobs.reject { |k, _| %w[release attest].include?(k) }
  check("no other job requests write", others.values.none? { |j| j["permissions"].to_s.include?("write") })
  # --- provenance attestation ---
  at = jobs["attest"]
  check("attest job exists", at.is_a?(Hash))
  if at
    check("attest job permissions are exactly contents: read, id-token: write, attestations: write",
          at["permissions"] == { "contents" => "read", "id-token" => "write", "attestations" => "write" }, at["permissions"].inspect)
    check("attest job needs build", Array(at["needs"]).include?("build"))
    ap = (at["steps"] || []).find { |s| s["uses"].to_s.start_with?("actions/attest-build-provenance@") }
    check("attest job uses SHA-pinned actions/attest-build-provenance", ap && ap["uses"] =~ /@[0-9a-f]{40}\z/)
    check("attestation covers every release archive", ap && (ap["with"] || {})["subject-path"] == "dist/mobhook-*.tar.gz")
    check("attest job verifies per-artifact checksums first",
          (at["steps"] || []).map { |s| s["run"].to_s }.join.include?("shasum -a 256 -c"))
    check("attest job has no secrets", at.to_s !~ /secrets\./)
  end
  check("release job waits for attestation", Array(jobs["release"]["needs"]).include?("attest"))
  check("release.yml has no build cache (no rust-cache / actions/cache)",
        steps_of(rel).none? { |_, s| s["uses"].to_s =~ %r{\A(Swatinem/rust-cache|actions/cache)@} })
  v = jobs["verify"]["steps"]
  check("verify checkout uses fetch-depth: 0",
        v.any? { |s| s["uses"].to_s.start_with?("actions/checkout@") && (s["with"] || {})["fetch-depth"] == 0 })
  vs = v.find { |s| s["run"].to_s.include?("validate-release-tag.sh") }
  check("verify runs validate-release-tag.sh", !vs.nil?)
  check("verify passes tag via env var RELEASE_TAG", vs && vs["env"] && vs["env"]["RELEASE_TAG"] == "${{ github.ref_name }}")
  check("verify runs cargo test --locked", v.any? { |s| s["run"].to_s.include?("cargo test --locked") })
  tap = jobs["update-homebrew"]["steps"].find { |s| (s["with"] || {})["repository"].to_s.include?("homebrew-mobhook") }
  check("tap checkout found", !tap.nil?)
  check("tap checkout has persist-credentials: false", tap && tap["with"]["persist-credentials"] == false)
  hb = jobs["update-homebrew"]["steps"].map { |s| s["run"].to_s }.join("\n")
  check("homebrew job uses render-formula.sh", hb.include?("render-formula.sh"))
  check("homebrew job verifies tarballs against the SHA256SUMS this run published",
        hb.include?('shasum -a 256 -c "$RUNNER_TEMP/SHA256SUMS.expected"'))
  check("homebrew push uses GIT_ASKPASS", hb.include?("GIT_ASKPASS"))
  check("homebrew job does not set -x / echo token", !hb.include?("set -x") && hb !~ /echo[^\n]*TAP_TOKEN/)
  check("no formula heredoc left in workflow", !hb.include?("<<EOF") && !hb.include?("class Mobhook"))
  rs = jobs["release"]["steps"].map { |s| s["run"].to_s }.join("\n")
  check("release job writes SHA256SUMS before upload", rs.include?("> SHA256SUMS"))
  gh = jobs["release"]["steps"].find { |s| s["uses"].to_s.start_with?("softprops/action-gh-release@") }
  check("SHA256SUMS is uploaded as a release asset", gh && gh["with"]["files"].include?("SHA256SUMS"))
  # --- prerelease guard ---
  check("verify job exposes prerelease output",
        jobs["verify"]["outputs"] == { "prerelease" => "${{ steps.channel.outputs.prerelease }}" }, jobs["verify"]["outputs"].inspect)
  ch = jobs["verify"]["steps"].find { |s| s["id"] == "channel" }
  check("channel step exists after the tag validation step",
        ch && jobs["verify"]["steps"].index(ch) > jobs["verify"]["steps"].index(vs))
  check("channel step reads tag from env RELEASE_TAG only",
        ch && ch["env"] == { "RELEASE_TAG" => "${{ github.ref_name }}" } && !ch["run"].include?("${{"))
  check("channel step writes prerelease=true/false to GITHUB_OUTPUT",
        ch && ch["run"].include?("prerelease=true") && ch["run"].include?("prerelease=false") && ch["run"].include?("$GITHUB_OUTPUT"))
  check("release job passes prerelease from verify output to action-gh-release",
        gh && gh["with"]["prerelease"] == "${{ needs.verify.outputs.prerelease }}", gh && gh["with"]["prerelease"].inspect)
  check("release job still needs verify (for the output)", Array(jobs["release"]["needs"]).include?("verify"))
  check("update-homebrew is skipped unless verify says prerelease == 'false' (fail-closed)",
        jobs["update-homebrew"]["if"].to_s.strip == "needs.verify.outputs.prerelease == 'false'", jobs["update-homebrew"]["if"].inspect)
  check("update-homebrew still needs verify and release",
        (%w[verify release] - Array(jobs["update-homebrew"]["needs"])).empty?)
  check("only update-homebrew carries a job-level if", jobs.reject { |k, _| k == "update-homebrew" }.values.none? { |j| j.key?("if") })
  # Behavioural: run the channel step's bash against sample tags.
  if ch
    require "tmpdir"
    require "open3"
    {
      "v0.4.0-rc.1" => "true", "v1.2.3-beta" => "true", "v1.2.3-0" => "true",
      "v0.4.0" => "false", "v10.20.30" => "false", "v1.2.3-" => "false"
    }.each do |tag, want|
      Dir.mktmpdir do |d|
        out = File.join(d, "out")
        File.write(out, "")
        _o, _e, st = Open3.capture3({ "RELEASE_TAG" => tag, "GITHUB_OUTPUT" => out }, "bash", "-c", ch["run"])
        got = File.read(out).strip
        check("channel step: #{tag} => prerelease=#{want}", st.success? && got == "prerelease=#{want}", got)
      end
    end
  end
  inst = jobs["build"]["steps"].find { |s| s["name"] == "Install cross" }
  check("cross installed by full commit --rev, not a movable --tag",
        inst && inst["run"] =~ /--rev [0-9a-f]{40}(\s|\z)/ && !inst["run"].include?("--tag"), inst && inst["run"])
  cross_toml = File.join(root, "Cross.toml")
  cross_txt = File.exist?(cross_toml) ? File.read(cross_toml) : ""
  jobs["build"]["strategy"]["matrix"]["include"].select { |m| m["use-cross"] }.each do |m|
    sect = cross_txt[/^\[target\.#{Regexp.escape(m["target"])}\]\s*\nimage\s*=\s*"([^"]+)"/, 1]
    check("Cross.toml pins the #{m["target"]} image by sha256 digest", sect.to_s =~ /@sha256:[0-9a-f]{64}\z/, sect.inspect)
  end
  check("cross installed with --locked and a --tag/--rev",
        inst && inst["run"].include?("--locked") && inst["run"] =~ /--(tag|rev) \S+/)
  b = jobs["build"]["steps"].map { |s| s["run"].to_s }.join("\n")
  check("release build uses --locked", b.scan("build --release --locked").length == 2)
  tc = steps_of(rel).select { |_, s| s["uses"].to_s.start_with?("dtolnay/rust-toolchain@") }
  check("rust-toolchain action present in release.yml", !tc.empty?)
  # --- SHA256SUMS handed from release to update-homebrew ---
  sums = jobs["release"]["steps"].find { |s| s["id"] == "sums" }
  check("release job exposes sha256sums output",
        jobs["release"]["outputs"] == { "sha256sums" => "${{ steps.sums.outputs.sha256sums }}" }, jobs["release"]["outputs"].inspect)
  hbv = jobs["update-homebrew"]["steps"].find { |s| s["run"].to_s.include?("render-formula.sh") }
  check("update-homebrew receives SHA256SUMS from the release job via env",
        hbv && (hbv["env"] || {})["EXPECTED_SUMS"] == "${{ needs.release.outputs.sha256sums }}", hbv && hbv["env"].inspect)
  check("update-homebrew compares the downloaded SHA256SUMS byte-for-byte", hbv && hbv["run"].include?("cmp -s"))
  # Behavioural: release `sums` step -> GITHUB_OUTPUT -> update-homebrew verify step.
  if sums && hbv
    require "tmpdir"
    require "open3"
    targets = %w[aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-musl aarch64-unknown-linux-musl]
    Dir.mktmpdir do |d|
      dist = File.join(d, "dist")
      Dir.mkdir(dist)
      targets.each do |t|
        f = "mobhook-#{t}.tar.gz"
        File.write(File.join(dist, f), "archive #{t}\n")
        o, = Open3.capture2("shasum", "-a", "256", f, chdir: dist)
        File.write(File.join(dist, "#{f}.sha256"), o)
      end
      out = File.join(d, "gh_output")
      File.write(out, "")
      _o, e, st = Open3.capture3({ "GITHUB_OUTPUT" => out }, "bash", "-e", "-c", sums["run"], chdir: d)
      check("sums step runs on good artifacts", st.success?, e.strip)
      raw = File.read(out)
      expected = raw[/^sha256sums<<(\S+)\n(.*?)\n\1\n/m, 2]
      check("sums step writes a heredoc sha256sums output equal to SHA256SUMS",
            expected && expected + "\n" == File.read(File.join(dist, "SHA256SUMS")), raw)
      ws = File.join(d, "ws")
      FileUtils.mkdir_p(File.join(ws, ".github", "scripts"))
      File.write(File.join(ws, ".github", "scripts", "render-formula.sh"), "#!/usr/bin/env bash\necho rendered \"$@\" > \"$GITHUB_WORKSPACE/rendered\"\n")
      run_hb = lambda do |sums_content, expected_env|
        assets = File.join(d, "rt", "assets")
        FileUtils.rm_rf(File.join(d, "rt"))
        FileUtils.mkdir_p(assets)
        targets.each { |t| FileUtils.cp(File.join(dist, "mobhook-#{t}.tar.gz"), assets) }
        File.write(File.join(assets, "SHA256SUMS"), sums_content)
        FileUtils.rm_f(File.join(ws, "rendered"))
        env = { "RUNNER_TEMP" => File.join(d, "rt"), "GITHUB_WORKSPACE" => ws, "RELEASE_TAG" => "v9.9.9",
                "EXPECTED_SUMS" => expected_env.to_s }
        _o2, _e2, st2 = Open3.capture3(env, "bash", "-e", "-c", hbv["run"])
        [st2.success?, File.exist?(File.join(ws, "rendered"))]
      end
      good = File.read(File.join(dist, "SHA256SUMS"))
      check("homebrew verify passes when release SHA256SUMS matches the job output", run_hb.call(good, expected) == [true, true])
      tampered = good.sub(/\A[0-9a-f]/) { |c| c == "0" ? "1" : "0" }
      check("homebrew verify fails when the release SHA256SUMS was swapped", run_hb.call(tampered, expected) == [false, false])
      check("homebrew verify fails when the release job output is empty", run_hb.call(good, "") == [false, false])
    end
  end
end

# --- ci.yml -----------------------------------------------------------------
ci = docs["ci.yml"]
if ci
  runs = steps_of(ci).map { |_, s| s["run"].to_s }
  check("ci.yml permissions: contents: read", ci["permissions"] == { "contents" => "read" })
  check("ci cargo test uses --locked", runs.any? { |r| r.start_with?("cargo test --locked") })
  check("ci cargo clippy uses --locked", runs.any? { |r| r.start_with?("cargo clippy --locked") })
  check("ci release build uses --locked", runs.any? { |r| r.start_with?("cargo build --release --locked") })
  on = ci["on"] || ci[true]
  check("ci triggers: push to main, pull_request to main, schedule",
        on.is_a?(Hash) && on["push"] == { "branches" => ["main"] } &&
        on["pull_request"] == { "branches" => ["main"] } && on["schedule"].is_a?(Array), on.inspect)
  crons = Array(on["schedule"]).map { |e| e["cron"].to_s }
  check("ci schedule is a single weekly cron (5 fields, day-of-week set)",
        crons.length == 1 && crons[0].split.length == 5 && crons[0].split[2..3] == %w[* *] && crons[0].split[4] =~ /\A[0-6]\z/, crons.inspect)
  check("ci has no pull_request_target / workflow_run trigger", !on.key?("pull_request_target") && !on.key?("workflow_run"))
  check("scheduled run skips the test job", ci["jobs"]["test"]["if"].to_s.strip == "github.event_name != 'schedule'", ci["jobs"]["test"]["if"].inspect)
  check("ci workflow does not reference secrets", File.read(File.join(wf_dir, "ci.yml")) !~ /\$\{\{\s*secrets\./)
  au = ci["jobs"]["audit"]
  check("audit job exists", au.is_a?(Hash))
  if au
    asteps = au["steps"] || []
    check("audit job permissions are exactly contents: read", au["permissions"] == { "contents" => "read" }, au["permissions"].inspect)
    check("audit job has no job-level if (runs on every trigger)", !au.key?("if"))
    check("audit job has no env/secrets passthrough", !au.key?("env") && asteps.none? { |s| s.key?("env") })
    check("audit job uses only SHA-pinned actions",
          asteps.select { |s| s["uses"] }.all? { |s| s["uses"] =~ /\A[^@]+@[0-9a-f]{40}\z/ } && asteps.any? { |s| s["uses"] })
    co = asteps.find { |s| s["uses"].to_s.start_with?("actions/checkout@") }
    check("audit checkout sets persist-credentials: false", co && (co["with"] || {})["persist-credentials"] == false)
    check("audit job uses the repo-pinned rust-cache",
          asteps.any? { |s| s["uses"].to_s == steps_of(ci).find { |jn, x| jn == "test" && x["uses"].to_s.start_with?("Swatinem/rust-cache@") }&.last&.fetch("uses") })
    ar = asteps.map { |s| s["run"].to_s }
    check("audit installs cargo-audit with --locked and an exact x.y.z --version",
          ar.any? { |r| r =~ /\Acargo install cargo-audit --locked --version \d+\.\d+\.\d+\z/ }, ar.inspect)
    ins = ar.index { |r| r.start_with?("cargo install cargo-audit") }
    run = ar.index { |r| r.strip == "cargo audit" }
    check("audit runs plain `cargo audit` after install (fails on vulnerabilities only)",
          ins && run && run > ins, ar.inspect)
    check("audit does not escalate warnings (no --deny warnings/unmaintained/yanked)",
          ar.none? { |r| r =~ /--deny|-D\s|deny\s*=/ })
  end
  aa = ci["jobs"]["audit-alert"]
  check("audit-alert job exists", aa.is_a?(Hash))
  if aa
    check("audit-alert runs only when a scheduled audit failed",
          aa["if"].to_s.include?("failure()") && aa["if"].to_s.include?("github.event_name == 'schedule'"), aa["if"].inspect)
    check("audit-alert needs audit", Array(aa["needs"]).include?("audit"))
    check("audit-alert permissions are exactly issues: write", aa["permissions"] == { "issues" => "write" }, aa["permissions"].inspect)
    check("audit-alert does not check out code", (aa["steps"] || []).none? { |s| s["uses"] })
    check("audit-alert filters issue lines to advisory ID + crate",
          (aa["steps"] || []).map { |s| s["run"].to_s }.join.include?("^RUSTSEC-[0-9]{4}-[0-9]{4} [A-Za-z0-9_-]+$"))
    check("audit job exports findings for the alert", ci["jobs"]["audit"]["outputs"].to_h.key?("findings"))
  end
  others = ci["jobs"].reject { |k, _| %w[audit audit-alert].include?(k) }
  check("other ci jobs keep default read-only permissions (no job-level override)",
        others.values.none? { |j| j.key?("permissions") })
end

# --- dependabot -------------------------------------------------------------
if dep.is_a?(Hash)
  ups = dep["updates"] || []
  %w[github-actions cargo].each do |eco|
    u = ups.find { |x| x["package-ecosystem"] == eco }
    check("dependabot covers #{eco} weekly", u && u["schedule"]["interval"] == "weekly")
  end
  check("dependabot version 2", dep["version"] == 2)
  %w[github-actions cargo].each do |eco|
    u = ups.find { |x| x["package-ecosystem"] == eco } || {}
    g = (u["groups"] || {}).values
    check("dependabot #{eco} groups security updates", g.any? { |x| x["applies-to"] == "security-updates" })
  end
end

# --- CODEOWNERS -------------------------------------------------------------
co_path = File.join(root, ".github", "CODEOWNERS")
co = File.exist?(co_path) ? File.read(co_path).lines.map(&:strip).reject { |l| l.empty? || l.start_with?("#") } : []
%w[/.github/ /presets/ /Cargo.toml /Cargo.lock /SECURITY.md].each do |pth|
  check("CODEOWNERS covers #{pth}", co.any? { |l| l.split.first == pth && l.split.length >= 2 })
end

puts "workflow-checks: #{$pass} passed, #{$fail} failed"
exit($fail.zero? ? 0 : 1)

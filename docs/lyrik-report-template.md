# Lyrik assessment report template

A report written from a Lyrik run, or a set of runs, plus any reading and
reproduction the operator did around them. Fill every section. Keep the
section order. The template is prose, not a schema: the headings are fixed, the
bracketed notes are guidance to delete.

## Status and severity

Every finding carries a **status**, one of three, and nothing else:

- **Reproduced**: shown to fire by running it, on a stack named in Scope and
  method.
- **Confirmed by reading**: established from the source, not run.
- **Candidate**: tool output not yet verified by reading or running.

A **Candidate is not a finding.** Candidates are listed only in the appendix,
never in the findings section and never in the summary count as a finding.
Promote a candidate by reading or running it, then it becomes Confirmed by
reading or Reproduced and moves up.

Every finding carries a **CVSS v4.0 vector, base score and per-metric
breakdown**. Give the vector string, the base score with its qualitative
rating (Critical / High / Medium / Low), and a one-line note on each metric
that is not obvious, in the form:

```
- **CVSS v4.0**
  - **Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`
  - **Base score:** 8.7 (High).
  - **AV:N** reached over the network.
  - ... one line per metric that needs it ...
```

Compute the score; do not estimate it. The finding's headline **severity tier
is the CVSS base rating**.

**Where a deployment choice decides severity, give the score conditionally.**
State the vector and score for the case the reproduction or reading
establishes, then one sentence for the other case, for example "8.7 (High) if
the bucket is not meant to be public; None if it is", or a second vector and
score when the two cases differ in more than one metric (as for a finding that
is cross-user on one path and self-only on another). This mirrors a weak-key
versus strong-key split: one finding, two honest scores. The deployment
question itself goes in Open questions.

**Candidates get no score.** A Candidate is tool output not yet verified; it is
not a finding and carries no vector.

---

## Front matter

- **Report**: [report number]
- **Target**: [project, repository]
- **Revision**: [pinned commit, and any local commits added for the review]
- **Date**: [ISO date]
- **Author**: [who wrote the report]
- **Handling**: [who it is for and how it may be shared]

## Summary

[One paragraph: what was assessed, the shape of what was found, and the single
most important thing the reader should act on. No lists here.]

| Severity | Reproduced | Confirmed by reading | Total |
|---|---|---|---|
| Critical | | | |
| High | | | |
| Medium | | | |
| Low | | | |
| Info | | | |
| **Total** | | | |

[The table counts findings only. Candidates are not in it. Status columns are
the two finding statuses; a Candidate column does not belong here.]

## Scope and method

- **Read**: [what source was read: components, directories, the revision].
- **Run**: [what was executed, and on what: local stack, versions, mail
  catcher, how users and data were set up. If nothing was run, say so.]
- **Differences from production**: [every way the thing assessed differs from
  what runs in production: component versions, config flags changed for the
  test, data. This bounds what a Reproduced result proves.]
- **Not covered**: [what the review did not reach, so the reader does not read
  silence as assurance. Expanded in the appendix.]

[State plainly if the live service was never touched.]

## Findings

[Most serious first. One `###` block per finding. Omit no field; write "none"
where a field does not apply.]

### [n]. [Title]

- **Severity**: [tier]
- **Status**: [Reproduced | Confirmed by reading]
- **Class**: [e.g. access_control, auth, injection, xss]
- **Location**: [file:line, and any second site]
- **Precondition**: [what the attacker must already hold or do, in the first
  line, before any effect. If the precondition narrows the impact, say how.]
- **Description**: [what the defect is, in the code, step by step.]
- **Impact**: [what it lets the attacker do, named against the threat model's
  harms.]
- **Evidence**: [for Reproduced, **embed the actual request/response or command
  logs**, with the stack and versions named in Scope and method, so a reader can
  follow the finding from the document alone, not a summary. For Confirmed by
  reading, the citations that establish it.]
- **Remediation**: [the specific fix, at the named location.]
- **CVSS v4.0**: [vector, base score with rating, per-metric breakdown, and the
  conditional score where a deployment choice decides severity. See Status and
  severity.]

## Open questions

[Things the review could not settle because they depend on how the target is
deployed or operated, kept apart from findings so a deployment question is not
read as a confirmed defect. One bullet each, phrased as the question whose
answer decides whether a latent item bites.]

## Appendix

### Candidates not promoted

[Tool output that was not verified by reading or running, with why it was set
aside, in security terms. These are not findings. Omit the section if there is
nothing to record.]

### Coverage gaps

[What the review could not cover on this target, by area, so the summary's
counts are read against what was in reach.]

---
name: testing-standards
description: Language-neutral testing standards for generated and reviewed tests. Used by /write-tests, /develop-story, and the test-writer agent. Project-specific conventions come from extensions/test-standards.md.
---

# Testing standards

## What a good test here looks like
- **Behaviour, not implementation.** Assert on observable results: return values, persisted state, emitted events, and rendered output. Avoid asserting on private helpers or call order unless order is the behaviour.
- **One reason to fail.** Each test checks one behaviour. Name it so the failure message reads as a sentence, for example "returns 404 when the order does not belong to the caller".
- **Deterministic.** No real clocks, random values without a fixed seed, network calls, or dependence on test order. Inject time and randomness.
- **Independent.** Each test sets up its own state and cleans up after itself.

## Coverage of a changed unit
For every new or changed public function, endpoint, or component, cover:
1. The happy path.
2. Boundary values: empty, zero, one, maximum, just over maximum.
3. Invalid input at the boundary: null or missing, wrong type, malformed.
4. Each error branch the code takes, and what the caller sees.
5. A regression test for any bug the change fixes. It must fail before the fix and pass after it.

## Mocking
- Follow the mocking approach the project already uses. Read two existing tests first.
- Do not add a mocking library the project does not already use. Prefer the standard library's tools.
- Mock at the boundary you do not own (network, database, clock, filesystem). Do not mock the unit under test.

## Running tests
- Run only the new or changed tests first, then the related existing tests, then the full suite if the config provides a fast test command.
- A test that fails after three fix attempts is reported, not skipped or deleted.
- Never weaken an assertion to make a test pass. If behaviour changed on purpose, update the assertion and say why in the report.

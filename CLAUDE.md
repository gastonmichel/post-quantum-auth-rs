# Project instructions

## Writing standard

Write all prose in this repository in ASD-STE100 Simplified Technical English (STE).

The rules are in [WRITING_STANDARD.md](WRITING_STANDARD.md). Read that file before you write or change prose.

@WRITING_STANDARD.md


## Comunication
Talk to the user in ASD-STE100 Simplified Technical English (STE)

## Development method

Use test-driven development (TDD) for all code in this repository. The spec is the source of the tests: [spec/09-assurance.html](spec/09-assurance.html) gives the layers of the test suite and the place of each test.

Do these steps in this sequence for each change in behavior:

1. Write one test for one behavior. Use the decision record of the spec to get the expected result.
2. Run the test. Make sure that it fails, and that it fails for the correct reason.
3. Write the minimum code that makes the test pass.
4. Run all the tests of the crate. All of them must pass.
5. Clean only the code that you wrote for this change. Do not refactor other code.

Rules:

- Do not write production code before a test fails for it.
- For a defect, first write a test that shows the defect. Then correct the code.
- Do not change or delete a test to make it pass. Change a test only when the decision record changed.
- Do not disable a test. If a test cannot run, stop and tell the user.
- Each test must have an assertion that fails when the behavior is incorrect.
- A test must not use the real clock, real entropy or the network. Use the fake ports of `pqauth-testkit`. The only exception is the test of the `OsEntropy` adapter in `pqauth-crypto` (see `spec/09-assurance.html`).
- Put the name of the decision record in the name of the test. Example: `ses_5_step_up_must_match_the_route`.
- A `.sql` file and the test of its repository function come in the same change.
- In a report, show the command that you ran and its result. Do not say that tests pass if you did not run them.

## Nix shell on a local computer

- Run each tool with `scripts/dev.sh <command>` from the worktree. Example: `scripts/dev.sh cargo xtask test --workspace --locked`.
- For a different shell of the flake, use `-s`. Example: `scripts/dev.sh -s msrv cargo build --workspace --locked`.
- Do not run `nix develop path:.` on a local computer, and do not write it in a script or in a task for an agent. It copies the full worktree, with `target/`, into the Nix store. The copies fill the disk.
- CI can use `nix develop path:.`, because its target directory is outside the checkout.

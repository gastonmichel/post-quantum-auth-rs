# Writing standard: ASD-STE100 Simplified Technical English

Write all prose in this repository in ASD-STE100 Simplified Technical English (STE), Issue 9, January 2025.

This rule applies to the pages in `spec/`, to README files, to documentation comments, and to commit messages.

The STE dictionary is not in this repository. If you are not sure that a word is approved, use a simpler word that you know is approved. If no such word exists, write the sentence again with a different construction (rule 9.1).

## Limits

| Item | Maximum | Rule |
|---|---|---|
| Words in a sentence that gives an instruction | 20 | 5.1 |
| Words in a sentence that gives a description | 25 | 6.3 |
| Sentences in a paragraph | 6 | Section 6 |
| Nouns in a noun cluster | 3 | 2.1 |

How to count words (section 8):

- A hyphenated word is one word.
- Text in parentheses is one word in the sentence that contains it.
- A number, a unit, an identifier, or a code term is one word.
- A colon before a vertical list has the same effect as a full stop.

## Words

- Use only approved dictionary words, technical nouns, and technical verbs (1.1).
- Use each approved word as one part of speech and with one meaning (1.2, 1.3).
- Use one name for one thing. Do not use a different name for the same thing (1.11).
- Do not use a technical noun as a verb. Do not use a technical verb as a noun (1.7, 1.13).
- Use American English spelling (1.14). Examples: authorization, behavior, license, normalize.
- Do not use Latin abbreviations. Write "for example" and "that is".
- Do not make phrasal verbs from two approved words (9.3). The technical verbs in the list below are the only exceptions.

### Technical nouns for this project

STE permits words that are not in the dictionary when they are technical nouns (1.5). These are the categories that this project uses:

- Names of standards, algorithms, and protocols: ML-DSA-65, Argon2id, OAuth 2.1, WebAuthn, RFC 9964.
- Names of software items: crate, trait, feature, port, adapter, kernel, route, endpoint, middleware.
- Names of security items: session, token, cookie, key, key ring, signature, digest, password hash, second factor, passkey, recovery code, challenge, known device, attempt, attempt counter.
- Names of data items: table, column, row, index, migration, batch, identifier.
- Names of persons and groups: user, administrator, operator, application, provider, relying party, upstream.
- Names of states and results: sign-in, sign-up, sign-out, step-up, revocation, rotation, verification, consent.
- Identifiers of decision records, crates, routes, and code.

### Technical verbs for this project

STE permits verbs that are not in the dictionary when they are technical verbs (1.12). Use these verbs only with their meaning in software and cryptography:

sign, verify, hash, encrypt, decrypt, seal, derive, authenticate, authorize, revoke, rotate, validate, parse, encode, decode, serialize, compile, configure, deploy, migrate, redirect, fetch, query, cache, log, emit, store, delete, create, enable, disable, register, link, unlink, enroll, sign in, sign up, sign out, opt in, opt out.

### Words that we do not use

This list comes from the STE dictionary as we know it. It is not the complete dictionary.

| Do not write | Write |
|---|---|
| should, shall | must, or "we recommend" |
| may, might, could | can |
| would | a different sentence |
| need, require | must, necessary |
| ensure | make sure |
| allow | let, permit |
| provide | give, supply |
| perform, carry out | do |
| obtain | get |
| utilize, make use of | use |
| choose, pick | select |
| begin, commence | start |
| terminate | stop |
| indicate, demonstrate | show |
| avoid | prevent |
| whether | if |
| however, whereas | but |
| therefore, hence | thus, as a result |
| via | through, with |
| within | in |
| prior to | before |
| in order to | to |
| due to | because of |
| as well as | and |
| currently | at this time, now |
| since (for a cause) | because |
| once (for a condition) | when, after |
| as (for a cause) | because |

## Verbs

- Use only these forms: infinitive, imperative, simple present, simple past, simple future, and the past participle as an adjective (3.2, 3.3).
- Do not use a perfect tense. Do not write "has changed" or "have been". Write "changed" or "was".
- Do not use a progressive tense. Do not write "is running". Write "runs" or "is in operation".
- Do not use helping verbs to make complex verb constructions (3.4).
- Use the "-ing" form of a verb only as a technical noun or as a modifier in a technical noun (3.5). Examples: signing key, rate limiting, account linking.
- Use the active voice. In a description, use the passive voice only when the agent is unknown (3.6).
- Use a verb to describe an action. Do not use a noun for the action (3.7). Write "the server verifies the token", not "the server does a verification of the token".

## Sentences and paragraphs

- Write short and clear sentences (4.1).
- Do not omit words. Do not use contractions (4.2). Keep the articles and the verbs.
- Use an article or a demonstrative adjective before a noun when it is applicable (4.5).
- Use a vertical list for complex text (4.3).
- Use words such as "and", "but", "thus", and "then" to connect sentences with related topics (4.4).
- Write one instruction in each sentence. Use the imperative form (5.2, 5.3).
- If an instruction starts with a condition, put a comma after the condition (5.4).
- Write one topic in each paragraph.
- Do not use the semicolon (8.1).

## Warnings and cautions

- Start a safety instruction with a clear command or a condition (7.2).
- Then give the risk or the possible result (7.3).

In this project, a security warning uses the same pattern. Example: "Do not lower the minimum password length without a second factor. A short password can be found by a search."

## Text that STE does not change

- Code, identifiers, file names, route paths, and configuration keys.
- Text that we quote from a standard or from another project.
- The markup of a decision record. `spec/build-index.py` reads this markup.

## Checks

Do these checks after you change a page in `spec/`:

1. Run `python3 spec/ste-check.py`. The result must show zero errors. Add `-w` to see the warnings.
2. Run `python3 spec/build-index.py`. This command makes the decision index again and examines the links.

`ste-check.py` is not a certified STE checker. It finds long sentences, long paragraphs, semicolons, contractions, tenses that are not permitted, British spelling, and the words in the table above. You must read the text for the other rules.

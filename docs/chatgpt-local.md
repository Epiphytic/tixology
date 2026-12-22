# ChatGPT plan usage for a local Codex conversation

Use this flow in the local open-source client. The browser asks for permission
to use the selected ChatGPT plan. Existing API configuration stays separate.
A failed ChatGPT request ends the turn.

Run `tix chatgpt login ACCOUNT --consent`. Use an account label of your
choice. Select the account and workspace in the browser. The client saves
each registration in the operating-system credential store. Use the same
label to authorize that registration again. Select a different label to
register a different account or workspace. Use `tix chatgpt status ACCOUNT`
to see whether the local registration permits ChatGPT plan usage.

Create an empty directory with mode 0700 outside the worktree. Use an
absolute canonical path to a trusted local Codex executable. From the
worktree, send a UTF-8 prompt on standard input.

```sh
tix chatgpt run ACCOUNT --executable /absolute/path/to/codex \
  --home /absolute/path/to/private-conversation --model MODEL < prompt.txt
```

Use the same account, model, worktree, and private directory for later
turns. The client renews access before starting app-server when necessary.
The new process resumes the recorded thread. A turn with an unknown outcome
blocks automatic resume. Use a new private directory to start a separate
conversation.

This local mode disables tool and plugin execution. The client sends only
the access token to the stdio app-server process. The refresh token and
retained ID token stay in the credential store. The client refuses to
read them from a Tix signing session.

Run `tix chatgpt logout ACCOUNT` to revoke the renewable session and clear
the local tokens. The account label, registration, and host identity remain
available for a later sign-in. Sign in again if a refresh has an unknown
outcome. Review usage in [ChatGPT Settings](https://chatgpt.com/#settings/Usage).

See the OpenAI documentation for [registration](https://developers.openai.com/siwc/token-sharing-open-source/sign-in),
[account management](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions),
and [Codex app-server](https://developers.openai.com/siwc/token-sharing-open-source/codex-app-server).

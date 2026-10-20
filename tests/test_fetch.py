import httpx
import respx
import trio

from security_overview.fetch import fetch_advisories, fetch_pulls, github_client

ADVISORIES = "https://api.github.com/orgs/acme/security-advisories"
PULLS = "https://api.github.com/repos/acme/repo-x-private/pulls"
TOKENS = {"acme": "token-acme"}


def run(coroutine_function):
    """Run one async call against a fake GitHub."""
    async def go():
        async with github_client() as client:
            return await coroutine_function(client)
    return trio.run(go)


@respx.mock
def test_advisories_follow_pagination_and_are_tagged_with_their_org():
    respx.get(ADVISORIES).mock(side_effect=[
        httpx.Response(200, json=[{"ghsa_id": "GHSA-1"}],
                       headers={"Link": f'<{ADVISORIES}?page=2>; rel="next"'}),
        httpx.Response(200, json=[{"ghsa_id": "GHSA-2"}]),
    ])

    advisories = run(lambda client: fetch_advisories(client, TOKENS, ["draft"]))
    assert [a["ghsa_id"] for a in advisories] == ["GHSA-1", "GHSA-2"]
    assert {a["org"] for a in advisories} == {"acme"}


@respx.mock
def test_advisories_survive_an_error(capsys):
    respx.get(ADVISORIES).mock(return_value=httpx.Response(403, text="forbidden"))
    assert run(lambda client: fetch_advisories(client, TOKENS, ["draft"])) == []
    assert "HTTP 403 forbidden" in capsys.readouterr().err


@respx.mock
def test_each_org_is_read_with_its_own_token():
    acme = respx.get("https://api.github.com/orgs/acme/security-advisories").mock(
        return_value=httpx.Response(200, json=[]))
    beta = respx.get("https://api.github.com/orgs/beta/security-advisories").mock(
        return_value=httpx.Response(200, json=[]))

    run(lambda client: fetch_advisories(
        client, {"acme": "token-acme", "beta": "token-beta"}, ["draft"]))
    assert acme.calls.last.request.headers["Authorization"] == "Bearer token-acme"
    assert beta.calls.last.request.headers["Authorization"] == "Bearer token-beta"


@respx.mock
def test_pulls_are_attached_to_the_advisory_they_belong_to():
    route = respx.get(PULLS).mock(return_value=httpx.Response(200, json=[{"number": 7}]))
    advisories = [
        {"org": "acme", "private_fork": {"html_url": "https://github.com/acme/repo-x-private"}},
        {"org": "acme", "private_fork": None},
    ]
    run(lambda client: fetch_pulls(client, TOKENS, advisories))
    assert advisories[0]["pulls"] == [{"number": 7}]
    assert advisories[1]["pulls"] == []
    assert route.calls.last.request.headers["Authorization"] == "Bearer token-acme"

import pytest

from app.threads_api.client import (
    ThreadsAPIClient,
    ThreadsAPIError,
)

from app.threads_api.models import (
    normalize_threads_post,
)

from app.threads_api.service import (
    ThreadsService,
)


class FakeThreadsClient:
    """
    Fake client used for unit testing.

    It does not contact the real Threads API.
    """

    def __init__(self):

        self.calls = []

    def get(
        self,
        endpoint,
        params=None,
    ):

        self.calls.append(
            {
                "endpoint": endpoint,
                "params": params,
            }
        )

        if endpoint == "/me":

            return {
                "id": "123456",
                "username": "test_user",
                "name": "Test User",
            }

        if endpoint == "/keyword_search":

            return {
                "data": [
                    {
                        "id": "post-1",
                        "text": (
                            "Urgent! Verify your account "
                            "https://example.com"
                        ),
                        "username": "test_user",
                        "permalink": (
                            "https://threads.net/@test_user/post/post-1"
                        ),
                        "timestamp": (
                            "2026-09-13T10:00:00+0000"
                        ),
                        "media_type": "TEXT",
                        "media_product_type": "THREADS",
                    }
                ]
            }

        return {}


def test_missing_access_token():

    client = ThreadsAPIClient(
        access_token=None
    )

    with pytest.raises(
        ThreadsAPIError
    ):

        client.get(
            "/me"
        )


def test_normalize_threads_post():

    data = {
        "id": "123",
        "text": "Hello Threads",
        "username": "tester",
        "permalink": (
            "https://threads.net/example"
        ),
        "timestamp": (
            "2026-09-13T10:00:00+0000"
        ),
    }

    post = normalize_threads_post(
        data
    )

    assert post.id == "123"
    assert post.text == "Hello Threads"
    assert post.username == "tester"


def test_fake_authenticated_user():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    response = (
        service.get_authenticated_user()
    )

    assert response["id"] == "123456"
    assert response["username"] == "test_user"


def test_search_posts():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    posts = service.search_posts(
        query="security",
        search_type="RECENT",
        limit=10,
    )

    assert len(posts) == 1
    assert posts[0].id == "post-1"
    assert "Verify" in posts[0].text


def test_search_rejects_empty_query():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    with pytest.raises(
        ValueError
    ):

        service.search_posts(
            query=""
        )


def test_search_rejects_invalid_type():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    with pytest.raises(
        ValueError
    ):

        service.search_posts(
            query="security",
            search_type="INVALID",
        )


def test_search_rejects_invalid_limit():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    with pytest.raises(
        ValueError
    ):

        service.search_posts(
            query="security",
            limit=0,
        )


def test_analyze_post():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    post = normalize_threads_post(
        {
            "id": "post-1",
            "text": (
                "Urgent! Verify your account "
                "https://example.com"
            ),
            "username": "test_user",
        }
    )

    result = service.analyze_post(
        post,
        save=False,
    )

    assert "risk_score" in result
    assert "risk_level" in result
    assert "fusion" in result
    assert "threads_metadata" in result

    assert (
        result["threads_metadata"]["id"]
        == "post-1"
    )


def test_search_and_analyze():

    client = FakeThreadsClient()

    service = ThreadsService(
        client=client
    )

    results = service.search_and_analyze(
        query="security",
        search_type="RECENT",
        limit=10,
        save=False,
    )

    assert len(results) == 1

    assert "risk_score" in results[0]

    assert (
        results[0][
            "threads_metadata"
        ]["id"]
        == "post-1"
    )

def test_normalize_threads_post():
    from app.threads_api.models import (
        normalize_threads_post,
    )

    post = normalize_threads_post(
        {
            "id": "123",
            "text": "Test Threads post",
            "username": "testuser",
            "permalink": "https://threads.net/@testuser/post/123",
            "timestamp": "2026-09-16T10:00:00+0000",
            "media_type": "TEXT_POST",
            "media_product_type": "THREADS",
        }
    )

    assert post.id == "123"
    assert post.text == "Test Threads post"
    assert post.username == "testuser"
    assert post.media_type == "TEXT_POST"


def test_normalize_threads_post_requires_id():
    from app.threads_api.models import (
        normalize_threads_post,
    )

    with pytest.raises(ValueError):
        normalize_threads_post(
            {
                "text": "Missing ID"
            }
        )


def test_search_and_analyze_initializes_results(
    monkeypatch,
):
    from app.threads_api.service import (
        ThreadsService,
    )
    from app.threads_api.models import (
        ThreadsPost,
    )

    service = ThreadsService()

    posts = [
        ThreadsPost(
            id="1",
            text="Test post",
            username="testuser",
        )
    ]

    monkeypatch.setattr(
        service,
        "search_posts",
        lambda **kwargs: posts,
    )

    monkeypatch.setattr(
        service,
        "analyze_post",
        lambda post, save=False: {
            "risk_score": 10,
            "threads_metadata": {
                "id": post.id
            },
        },
    )

    results = service.search_and_analyze(
        query="test",
        limit=1,
    )

    assert len(results) == 1
    assert results[0]["threads_metadata"]["id"] == "1"
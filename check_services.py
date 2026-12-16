"""Read-only local service diagnostics. Never opens agent sessions."""
import httpx


def check(client, base, qwen=False):
    try:
        def read(path):
            response = client.get(base + path)
            response.raise_for_status()
            value = response.json()
            return value if isinstance(value, dict) else {}

        if qwen:
            if read("/health").get("status") != "ok":
                return "неожиданный ответ /health"
            caps = read("/capabilities")
            if caps.get("mode") == "http-bridge" and "session_create" in (caps.get("features") or []):
                return "доступен HTTP API агентских сессий"
            return "сервис отвечает, API сессий не подтверждён"
        models = read("/models").get("data")
        if isinstance(models, list):
            return f"моделей в списке — {len(models)}"
        return "неожиданный формат списка моделей"
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            return f"HTTP {status}, доступ ограничен"
        return f"HTTP {status}"
    except httpx.TimeoutException:
        return "истекло время ожидания"
    except httpx.RequestError:
        return "нет соединения"
    except (ValueError, TypeError):
        return "неожиданный формат ответа"


if __name__ == "__main__":
    with httpx.Client(timeout=3, trust_env=False, follow_redirects=False) as client:
        for name, url in [
            ("Qwen Serve", "http://127.0.0.1:4170"),
            ("GigaCode Proxy", "http://127.0.0.1:8765/proxy/v1"),
            ("GigaCode", "http://127.0.0.1:8765/v1"),
        ]:
            client.cookies.clear()
            print(f"{name} ({url}) — {check(client, url, qwen=name == 'Qwen Serve')}")

import os

import aiohttp

LOG_TOKEN_USER = os.environ.get("LOG_TOKEN_USER")
LOG_TOKEN_REALM = os.environ.get("LOG_TOKEN_REALM")


async def logger(payload: dict, realm: str, collection: str):
    if not LOG_TOKEN_USER or not LOG_TOKEN_REALM or os.getenv("APP_ENV", "").lower() in {"test", "dev", "development", "local"}:
        return
    url = 'https://log.arz.ai'
    headers = {
        'X-token-user': LOG_TOKEN_USER,
        'X-token-realm': LOG_TOKEN_REALM
    }
    async with aiohttp.ClientSession() as session:
        async with session.put(url + f'/log/{realm}/{collection}',
                               headers=headers,
                               json={'data': payload}) as res:
            if res.status != 202:
                raise RuntimeError("Access logger did not accept the request")

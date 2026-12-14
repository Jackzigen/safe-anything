import aiohttp
import urllib3

connector = aiohttp.TCPConnector(ssl=False)
resp = await session.get(url, ssl=False)
legacy = aiohttp.TCPConnector(verify_ssl=False)
http = urllib3.PoolManager(cert_reqs="CERT_NONE")
db = await asyncpg.connect(dsn, ssl=False)
safe = await session.get(url, ssl=ctx)

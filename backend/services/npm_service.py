import httpx

async def get_package(package_name):
    url = f"https://registry.npmjs.org/{package_name}"

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response = await client.get(url)

    if response.status_code == 404:
        return None

    response.raise_for_status()
    return response.json()

async def get_package_version(package_name,version):
    url=f"https://registry.npmjs.org/{package_name}/{version}"

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response=await client.get(url)
    if response.status_code==404:
        return None
    
    response.raise_for_status()
    return response.json()

async def get_downloads(package_name):
    import urllib.parse

    encoded_name = urllib.parse.quote(
        package_name,
        safe=""
    )

    url = (
        "https://api.npmjs.org/downloads/"
        f"point/last-month/{encoded_name}"
    )

    async with httpx.AsyncClient(
        trust_env=False,
        timeout=10.0
    ) as client:
        response = await client.get(url)

    if response.status_code != 200:
        return 0

    data = response.json()

    return data.get("downloads", 0)
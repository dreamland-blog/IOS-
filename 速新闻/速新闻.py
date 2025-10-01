import requests
import time
from urllib.parse import urlencode
import random
import hashlib

def sha256_encrypt(text):
    """SHA256加密函数"""
    sha256_hash = hashlib.sha256()
    if isinstance(text, str):
        text = text.encode('utf-8')
    sha256_hash.update(text)
    return sha256_hash.hexdigest()

cookies = {
    'sangfor': '47980604',
}

headers = {
    'Host': 'www.suxinwen.cn',
    'Accept': '*/*',
    # 'Cookie': 'sangfor=47980604',
    'User-Agent': 'SuXinWen/5.4.2 (iPhone; iOS 16.0.3; Scale/3.00) NetType/WIFI Platform/iOS Palau/1.4 Client/5.4.2 (Apple; iPhone10,3) DeviceId/8b107ddec636d46cee616f269ffa8651 CityId/321300 Terminal/mobile AreaId/321300',
    'Accept-Language': 'zh-Hans;q=1, en;q=0.9',
}

params = {
    'category_id': '575',
    'city_id': '321300',
    'client_id': '321300',
    'client_ver': '5.4.2',
    'current_page': '14',
    'device_id': '8b107ddec636d46cee616f269ffa8651',
    'nonce': str(random.randint(100000, 999999)),
    'openid': '',
    'platform': '1',
    'timestamp': str(int(time.time())),
}
params_ = urlencode(params)
signature = str(sha256_encrypt(params_))
params['signature'] = signature

# response = requests.get('https://www.suxinwen.cn/api/v1/news', params=params, cookies=cookies, headers=headers)
response = requests.get('https://www.suxinwen.cn/api/v1/news', params=params, cookies=cookies, headers=headers,verify=False).text
print(response)



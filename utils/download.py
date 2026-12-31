# -*- coding: utf-8 -*-
import copy
import json
from datetime import datetime, timedelta, timezone
import os
import requests
from requests.adapters import HTTPAdapter
from utils.timeUtils import datetime_to_milliseconds, get_today_download_time

headers = {
    "Content-Type": "application/json",
    "Accept": "application/json",
}

IPHOST_PREFIX="ip@"


def buildReq(properties, base_query, start_time, end_time):
    payloadTmp = {
        "query": base_query,
        "dbType": "ElasticSearch"
    }
    size = properties.get('source_req_size', 1000)
    start_time_str = datetime.fromtimestamp(start_time / 1000).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + '+0800' 
    end_time_str = datetime.fromtimestamp(end_time / 1000).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + '+0800' 
    payloadTmp['query'] = payloadTmp['query'] + f" (`@timestamp` > '{start_time_str}')  (`@timestamp` < '{end_time_str}') | sort by `@timestamp` desc, `@rownumber` desc | head {size} "
    return payloadTmp


def batchDownloadLog(properties):
    download_source = properties.get('download_source', 'elasticsearch-1_cluster:aums.hq.app.log*')
    download_paths = properties.get('download_paths', '/level2/log/transaction/all.log')
    
    queryOneIp = f"search source={download_source}  (hostip=\"REPLACEMENT_IP\") (`@path`=\"{download_paths}\")"
    queryIpList = f"search source={download_source}  (hostip in (\"REPLACEMENT_IP\")) (`@path`=\"{download_paths}\")"

    ip_logname_map = {key.replace(IPHOST_PREFIX, ""): value for key, value in properties.items() if key.startswith(IPHOST_PREFIX)}
    downloadUrl=properties['downloadUrl']
    start_time_str = properties['start_download']
    end_time_str = properties['end_download']
    if properties.get('todayLog') == 'Y':
        start_time, end_time = get_today_download_time(start_time_str, end_time_str)
    else:
        start_time = datetime_to_milliseconds(start_time_str)
        end_time = datetime_to_milliseconds(end_time_str)

    if properties['oneLog'] == 'Y':
        today = datetime.now().strftime("%Y-%m-%d")
        output_file = os.path.join(properties['source_output_dir'], f'{today}_all.txt')
        ipList = ip_logname_map.keys()
        base_query = queryIpList.replace('REPLACEMENT_IP', '","'.join(ipList))
        try:
            downloadOneLog(downloadUrl, output_file, start_time, end_time, properties, base_query)
        except Exception as e:
            print(f'download log failed.{e}')
    else:
        for ip, logname in ip_logname_map.items():
            output_file=os.path.join(properties['source_output_dir'],f'{logname}.txt')
            base_query = queryOneIp.replace('REPLACEMENT_IP', ip)
            try:
                downloadOneLog(downloadUrl, output_file, start_time, end_time, properties, base_query)
            except Exception as e:
                print(f'download log failed.{e}')
    print("download log finished!")

def downloadOneLog(downloadUrl, output_file, start_time, end_time, properties, base_query):
    payloadTmp = buildReq(properties, base_query, start_time, end_time)
    print(f'start to download from: {payloadTmp}')
    if os.path.exists(os.path.dirname(output_file)) and os.path.isfile(output_file):
        os.remove(output_file)
    while True:
        session = requests.Session()
        retries_adapter = HTTPAdapter()
        session.mount('http://', retries_adapter)
        session.mount('https://', retries_adapter)
        r = session.post(downloadUrl, data=json.dumps(payloadTmp), headers=headers)

        if not r.text:
            print(f'no data.')
            break
        result = json.loads(r.text)
        events = result['data']['result']['values']
        # events = result['entity']['events']
        if not events:
            print("No more events. Stop!")
            break

        if not os.path.exists(os.path.dirname(output_file)):
            os.makedirs(os.path.dirname(output_file))

        last_time = events[-1]['source'].get('@timestamp', '')
        idx = len(events) - 1
        # print(last_time)
        while idx >= 0 and events[idx]['source'].get('@timestamp', '') == last_time:
            idx -= 1
        if idx > 0:
            events = events[:idx + 1]
            last_time = events[-1]['source'].get('@timestamp', '')

        with open(output_file, 'a') as f:
            for event in events:
                message = event['source'].get('@message', '')
                hostname=event['source'].get('@hostname', '')
                hostip = event['source'].get('hostip', '')
                wrMessage={"hostname":hostname,"hostip":hostip,"message":message}
                f.write(json.dumps(wrMessage) + '\n')

        # last_message = events[-1]['source'].get('@message', '')

        if last_time:
            try:
                # 兼容处理：将可能出现的 Z 替换为标准时区 +0000
                time_str = last_time.replace("Z", "+0000")
                last_time_dt = datetime.strptime(time_str, "%Y-%m-%dT%H:%M:%S.%f%z")
                last_timestamp_ms = int(last_time_dt.timestamp() * 1000)
                payloadTmp = buildReq(properties, base_query, start_time, last_timestamp_ms)
                print(f"更新 end 时间为: {last_time_dt} 更新 end 时间为: {last_timestamp_ms}")
            except ValueError:
                print(f"error time_str: {last_time}")
                break
        # first_time = events[0]['source'].get('@timestamp', '')

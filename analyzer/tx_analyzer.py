# -*- coding: utf-8 -*-
import os
from collections import defaultdict
from common.base_analyzer import BaseLogAnalyzer
import time
import json
from datetime import datetime, timedelta, timezone
import re


####### Global variables and constants #######
queryOneIp="search source=elasticsearch-1_cluster:aums.hq.app.log*  (hostip=\"REPLACEMENT_IP\") (`@path`=\"/level2/log/transaction/all.log\")"
queryIpList="search source=elasticsearch-1_cluster:aums.hq.app.log*  (hostip in (\"REPLACEMENT_IP\")) (`@path`=\"/level2/log/transaction/all.log\")"
ERROR_CODE={
    'SUCCESS':0,
    'user_level': 10001,
    'exception': 20001,
    'unknown_exception': 30001
}

payload = {
    "query": queryOneIp,
    "dbType": "ElasticSearch"
}
headers = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "cookie": "sensorsdata2015jssdkcross=%7B%22distinct_id%22%3A%22Lahj5AFW%22%2C%22first_id%22%3A%22190ecc6f201acd-05703b8ec8b9fa4-19525637-1296000-190ecc6f2022780%22%2C%22props%22%3A%7B%22%24latest_traffic_source_type%22%3A%22%E7%9B%B4%E6%8E%A5%E6%B5%81%E9%87%8F%22%2C%22%24latest_search_keyword%22%3A%22%E6%9C%AA%E5%8F%96%E5%88%B0%E5%80%BC_%E7%9B%B4%E6%8E%A5%E6%89%93%E5%BC%80%22%2C%22%24latest_referrer%22%3A%22%22%7D%2C%22identities%22%3A%22eyIkaWRlbnRpdHlfbG9naW5faWQiOiJMYWhqNUFGVyIsIiRpZGVudGl0eV9jb29raWVfaWQiOiIxOTBlY2M2ZjIwMWFjZC0wNTcwM2I4ZWM4YjlmYTQtMTk1MjU2MzctMTI5NjAwMC0xOTBlY2M2ZjIwMjI3ODAifQ%3D%3D%22%2C%22history_login_id%22%3A%7B%22name%22%3A%22%24identity_login_id%22%2C%22value%22%3A%22Lahj5AFW%22%7D%2C%22%24device_id%22%3A%22190ecc6f201acd-05703b8ec8b9fa4-19525637-1296000-190ecc6f2022780%22%7D; gdp_user_id=gioenc-89a07e7d%2C2825%2C5d5d%2Ccbe7%2Cb00758b0b34a; ba17301551dcbaf9_gdp_session_id_sent=bfbe3909-0500-4015-b3af-b23ad64daf7a; ba17301551dcbaf9_gdp_sequence_ids={%22globalKey%22:135%2C%22VISIT%22:11%2C%22PAGE%22:30%2C%22VIEW_CLICK%22:80%2C%22VIEW_CHANGE%22:13%2C%22FORM_SUBMIT%22:5}; SESSION=NTczNjdmMGUtZjRlOC00NjIwLWI3ZDUtNzQ5NTMwMTY4ODhj"
    # "cookie":"sensorsdata2015jssdkcross=%7B%22distinct_id%22%3A%222BeSQC8t%22%2C%22first_id%22%3A%22193de155984581-0b9335728ce3468-1e525636-1764000-193de155985e22%22%2C%22props%22%3A%7B%22%24latest_traffic_source_type%22%3A%22%E7%9B%B4%E6%8E%A5%E6%B5%81%E9%87%8F%22%2C%22%24latest_search_keyword%22%3A%22%E6%9C%AA%E5%8F%96%E5%88%B0%E5%80%BC_%E7%9B%B4%E6%8E%A5%E6%89%93%E5%BC%80%22%2C%22%24latest_referrer%22%3A%22%22%7D%2C%22identities%22%3A%22eyIkaWRlbnRpdHlfbG9naW5faWQiOiIyQmVTUUM4dCIsIiRpZGVudGl0eV9jb29raWVfaWQiOiIxOTNkZTE1NTk4NDU4MS0wYjkzMzU3MjhjZTM0NjgtMWU1MjU2MzYtMTc2NDAwMC0xOTNkZTE1NTk4NWUyMiJ9%22%2C%22history_login_id%22%3A%7B%22name%22%3A%22%24identity_login_id%22%2C%22value%22%3A%222BeSQC8t%22%7D%2C%22%24device_id%22%3A%22193de155984581-0b9335728ce3468-1e525636-1764000-193de155985e22%22%7D; gdp_user_id=gioenc-4ad39b38%2Ccaa8%2C5367%2Ca3b0%2C45c7g03239aa; 9efc448025fb0946_gdp_session_id_sent=832c2d75-13f6-47ef-a866-f18067f18bfe; 9efc448025fb0946_gdp_sequence_ids={%22globalKey%22:71%2C%22VISIT%22:6%2C%22PAGE%22:11%2C%22VIEW_CLICK%22:56}; SESSION=NTlkM2QyMTQtZmQ5Ny00NTU2LTk5MzYtNWE5NTc2YTk1MDk3"
}
message_time_format = "%Y-%m-%d %H:%M:%S,%f"
GROUP_KEY_LEVEL_2='groupKeyLevel2'
KEY_STATISTICS_INFO='statisticsInfo'
KEY_FILTED_LOGNAME_PREFIX='filtedLogNamePrefix'
KEY_CHECK_PROCESS='checkOpenAndClose'
KEY_MATCH_COUNT='matchCount'
KEY_KEYWORDS='keywords'
FILE_NAME_EXCLUDE='exclude.txt'
IPHOST_PREFIX="ip@"
MARKET_PREFIX="market@"
CLOSE_CHECK_PREFIX="close_check@"

logs={
    'open finish': {'xlsCells': ['市场开市流程校验', '开市阶段检查各市场功能模块是否启动，且顺序正确', '模块启动异常'],KEY_STATISTICS_INFO: '出现模块开市异常条数',KEY_FILTED_LOGNAME_PREFIX:'market_open', KEY_CHECK_PROCESS: 'true'},
    'start': {'xlsCells': ['市场开市流程校验', '开市阶段检查各市场功能模块是否启动，且顺序正确', '模块启动异常'],KEY_STATISTICS_INFO: '出现模块开市启动异常条数',KEY_FILTED_LOGNAME_PREFIX:'market_open', KEY_CHECK_PROCESS: 'true'},
    'Send login message successful': {'xlsCells': ['市场开市流程校验', '开市阶段检查各市场功能模块是否启动，且顺序正确', '数据集群接入异常'],KEY_STATISTICS_INFO: '出现开市未成功发送登录消息条数',KEY_FILTED_LOGNAME_PREFIX:'market_open', KEY_CHECK_PROCESS: 'true'},
    'Login successful': {'xlsCells': ['市场开市流程校验', '开市阶段检查各市场功能模块是否启动，且顺序正确', '数据集群接入异常'],KEY_STATISTICS_INFO: '出现开市未登录成功异常条数',KEY_FILTED_LOGNAME_PREFIX:'market_open', KEY_CHECK_PROCESS: 'true'},
    'Subscribe successful': {'xlsCells': ['市场开市流程校验', '开市阶段检查各市场功能模块是否启动，且顺序正确', '数据集群接入异常'],KEY_STATISTICS_INFO: '出现开市未订阅成功异常条数',KEY_FILTED_LOGNAME_PREFIX:'market_open', KEY_CHECK_PROCESS: 'true'},
    'Received Eos message': {'xlsCells': ['市场闭市流程校验', '闭市阶段检查各市场功能模块是否启动，且顺序正确', '数据集群当天交易结束后、闭市前未接收过EOS消息'],KEY_STATISTICS_INFO: '出现闭市前数据集群未收到eos消息条数',KEY_FILTED_LOGNAME_PREFIX:'market_close' , KEY_CHECK_PROCESS: 'true'},
    'close finish': {'xlsCells': ['市场闭市流程校验', '闭市阶段检查各市场功能模块是否启动，且顺序正确', '模块关闭异常'],KEY_STATISTICS_INFO: '出现模块闭市异常条数',KEY_FILTED_LOGNAME_PREFIX:'market_close',  KEY_CHECK_PROCESS: 'true'},
    'has been stopped': {'xlsCells': ['市场闭市流程校验', '闭市阶段检查各市场功能模块是否启动，且顺序正确', '模块关闭异常'],KEY_STATISTICS_INFO: '出现模块闭市停止异常条数',KEY_FILTED_LOGNAME_PREFIX:'market_close',  KEY_CHECK_PROCESS: 'true'},
    'key generate failed': {'xlsCells': ['系统运行异常', '校验开市前认证是否正常', '密钥生成异常'],KEY_STATISTICS_INFO: '出现密钥生成异常条数',KEY_FILTED_LOGNAME_PREFIX:'auth'},
    'auth error': {'xlsCells': ['系统运行异常', '校验开市前认证是否正常', '密钥生成异常'],KEY_STATISTICS_INFO: '出现认证异常告警条数',KEY_FILTED_LOGNAME_PREFIX:'auth'},
    'discarded': {'xlsCells': ['系统运行异常', '检查当天是否有跳过的回补请求', '回补异常'],KEY_STATISTICS_INFO: '出现回补数据异常条数',KEY_FILTED_LOGNAME_PREFIX:'rebuild_missed'},
    'timeout': {'xlsCells': ['系统运行异常', '实时行情接收异常', '数据接收超时'],KEY_STATISTICS_INFO: '出现数据接收超时告警条数',KEY_FILTED_LOGNAME_PREFIX:'timeout_with_upstream'},
    'lost': {'xlsCells': ['系统运行异常', '实时行情接收异常', '数据包丢失'],KEY_STATISTICS_INFO: '出现数据包丢失告警条数',KEY_FILTED_LOGNAME_PREFIX:'lost_msg'},
    'ipSwitch': {'xlsCells': ['系统运行异常', '实时行情接收异常', '地址切换'],KEY_STATISTICS_INFO: '出现地址切换告警条数',KEY_FILTED_LOGNAME_PREFIX:'address_switch'},
    'Topic status error': {'xlsCells': ['系统运行异常', '实时行情接收异常', '数据集群主题状态查询异常'],KEY_STATISTICS_INFO: '出现数据集群主题状态查询异常告警条数',KEY_FILTED_LOGNAME_PREFIX:'topic_status'},
    'validCheckSum': {'xlsCells': ['系统运行异常', '实时行情接收异常', '校验和失败'],KEY_STATISTICS_INFO: '出现主题数据校验和异常告警条数',KEY_FILTED_LOGNAME_PREFIX:'invalid_topic_msg'},
    'excepted msgSeq': {'xlsCells': ['系统运行异常', '实时行情接收异常', '主题数据消息架构头序号不连续'],KEY_STATISTICS_INFO: '出现主题数据消息架构头序号不连续告警条数',KEY_FILTED_LOGNAME_PREFIX:'invalid_topic_msg'},
    'Message length error': {'xlsCells': ['系统运行异常', '实时行情接收异常', '单条主题数据消息长度超过4096'],KEY_STATISTICS_INFO: '出现单条主题数据消息长度超过4096告警条数',KEY_FILTED_LOGNAME_PREFIX:'invalid_topic_msg'},
    'Send subscribe request failed': {'xlsCells': ['系统运行异常', '实时行情接收异常', '主题数据订阅请求发送异常'],KEY_STATISTICS_INFO: '主题数据订阅请求发送异常',KEY_FILTED_LOGNAME_PREFIX:'invalid_topic_msg'},
    'Exception': {'xlsCells': ['系统运行异常', '其他捕获的异常', '出现包含Exception的日志'],KEY_STATISTICS_INFO: '出现exception告警条数',KEY_FILTED_LOGNAME_PREFIX:'exception'},
    'subscribe * error': {'xlsCells': ['系统运行异常', '实时行情订阅异常', '订阅异常'],KEY_STATISTICS_INFO: '出现订阅异常条数',KEY_FILTED_LOGNAME_PREFIX:'sub_fail'},
    'Scan timeout': {'xlsCells': ['市场闭市流程校验', '闭市阶段检查各市场功能模块是否启动', 'Scan模块关闭超时'],KEY_STATISTICS_INFO: '出现Scan模块关闭耗时超限告警',KEY_FILTED_LOGNAME_PREFIX:'market_close', KEY_CHECK_PROCESS: 'timeout'},
}

class TxLogAnalyzer(BaseLogAnalyzer):
    
    ####### Log Parser #######

    def batchAnalysisLog(self):
        start_time = time.time()
        source_output_dir = self.properties['source_output_dir'] #os.path.join(root_dir, 'data1')  # 日志文件夹的路径
        analysized_output_dir = self.properties['analysized_output_dir'] #'/Users/alan/Code/sse/LDDS/LDDS-code/Tool-local/LogChecker'
        holidays = self.properties['holiday']
        analysisRes={'ip':str(self.properties['host_ip']),'file_name':str(self.properties['soure_log_file_name']),'reason':'','code':ERROR_CODE.get('SUCCESS'),'state':1}
        if not os.path.exists(analysized_output_dir):
            os.makedirs(analysized_output_dir)
        
        print(f"INFO: start to analysis files in {source_output_dir}. \n")

        # 统计
        for logname in os.listdir(source_output_dir):
            if not logname.endswith('.txt'):
                print(f"WARNING: skip file {logname} since it's not a txt file.")
                continue

            if self.properties['oneLog'] == 'Y':
                today = datetime.now().strftime("%Y-%m-%d")
                if not logname.startswith(today):
                    print(f"WARNING: skip file {logname} since it doesn't start with today's date {today}.")
                    continue
        
            log_lines = []
            source_log_path = os.path.join(source_output_dir, logname)
            with open(source_log_path, 'r') as fileReader:
                log_lines = fileReader.readlines()
                if log_lines is None or len(log_lines) == 0:
                    print(f"WARNING: skip file {logname} since it's empty.")
                    continue

            cleaned_logs = self.clean_and_parse_logs(log_lines, holidays, self.properties)
            if cleaned_logs is None or len(cleaned_logs) == 0:
                print(f"WARNING: skip file {logname} since no log lines are within the specified time range and not in holidays.")
                continue
            
            print(f"INFO: start to analysis file {logname} with {len(cleaned_logs)} cleaned log lines.")

            # for log in cleaned_logs[:10]:
            #     print(f"DEBUG: cleaned log sample: {log.get('message')}")

            log_name_with_extension = os.path.basename(source_log_path)
            machine_name, file_extension = os.path.splitext(log_name_with_extension)
            analysize_result_dir = analysized_output_dir + "/" + machine_name
            
            if not os.path.exists(analysize_result_dir):
                os.makedirs(analysize_result_dir)
            
            statistics_file_path = os.path.join(analysize_result_dir, f"statistics_{machine_name}.txt")
            print(str(datetime.now()) + "--analysis: " + machine_name + " start!")
            with open(statistics_file_path, 'w') as file:
                file.write('')
            callbackFuncs = [check_market_open, login, receiveEos, check_market_close,
                            userAccess1, userAccess2, timeout, discard, lost, ipSwitch, topicStatusErr,
                            topicDataCheckErr1, topicDataCheckErr2, topicDataCheckErr3, exceptionAll, subSendErr, lddsSubErr]
            
            self.analysisOneLogFile(cleaned_logs, source_log_path, statistics_file_path, callbackFuncs, holidays, self.properties, analysisRes)
            
            excluded_file_path = os.path.join(analysize_result_dir, f"exclude_{machine_name}.txt")
            exclude(source_log_path, self.properties['exclude_keywords'], excluded_file_path, holidays, self.properties,analysisRes)
            print(str(datetime.now()) + "--analysis: " + machine_name + " end!")
        end_time = time.time()
        run_time = end_time - start_time
        print(f"analysize finished in {run_time :.2f}s")
        return analysisRes


    def clean_and_parse_logs(self, raw_lines, holidays, properties):
        cleaned_logs = []

        orgin_keywords = set(logs.keys())
        target_keywords = [re.escape(kw).replace(r'\*', '.*?') for kw in orgin_keywords]
        pattern = re.compile('|'.join(keyword for keyword in target_keywords))

        for line_str in raw_lines:
            line_str = line_str.strip()
            if not line_str: continue

            if not pattern.search(line_str):
                continue
                
            line_json = json.loads(line_str)
            message = line_json.get("message", "").strip()
            hostname = line_json.get("hostname", "")                

            if not message:
                continue

            if not within_specified_time(message, holidays, properties):
                continue

            parts = message.split(' ', 2)
            log_date = parts[0] if len(parts) > 0 else ""
            log_time = parts[1] if len(parts) > 1 else ""

            cleaned_logs.append({
                "raw_json_str": line_str,  # 保留原始字符串，供过滤日志写入时使用
                "hostname": hostname,
                "message": message,
                "date": log_date,
                "time": log_time
            })
        # 按时间顺序
        return cleaned_logs[::-1]


    def build_expected_context(self,host_market_map, logs):
        template = {}
        otherMkt_exclude_targets = {'Login successful', 'Send login message successful', 'Subscribe successful', 'Received Eos message'}

        for host, market_config in host_market_map.items():
            for market in market_config:
                marketName, modules = get_market_module(market)
            
                # 判断不同市场的 process_keywords
                if marketName.lower() != "SHBondMktD".lower():
                    process_keywords = [
                        k for k, v in logs.items() 
                        if v.get(KEY_CHECK_PROCESS) == 'true' and k not in otherMkt_exclude_targets
                    ]
                else:
                    process_keywords = [
                        k for k, v in logs.items() 
                        if v.get(KEY_CHECK_PROCESS) == 'true'
                    ]
                
                if "SHBondMkt".lower() in marketName.lower():
                    marketName = 'SHBondMkt'

                for module in modules:
                    for keyword in process_keywords:
                        if keyword in otherMkt_exclude_targets:
                            # Tuple Key: (host, marketName, module, keyword)
                            template[(host, marketName, "", keyword)] = False
                        else:
                            template[(host, marketName, module, keyword)] = False

        # now we have a template dict with all the expected (host, market, module, keyword), initial value is False
        return template

    def analysisOneLogFile(self, cleaned_logs : list, source_log_path, statistics_file_path, callbackFuncs, holidays, properties, analysisRes):
        context = {}
        results = {}
        expected_context = {}
        host_market_map = {}
        # 配置参数【（主机，市场）】= 时间间隔 
        close_check_limit_map = {}
        # 保存关键字出现的时间[(hostname, market, module, keywords)] = time
        close_time_context = {}

        for key, value in properties.items():
            if key.startswith(MARKET_PREFIX):
                host = key.replace(MARKET_PREFIX, "").replace("host_", "")
                modules = [m.strip() for m in value.split("|")]
                host_market_map.setdefault(host, []).extend(modules)
            elif key.startswith(CLOSE_CHECK_PREFIX):
                host = key.replace(CLOSE_CHECK_PREFIX, "").replace("host_", "")
                market_limits = [m.strip() for m in value.split("|")]
                for market_limit in market_limits:
                    if ":" in market_limit:
                        market_name, limit_str = market_limit.split(":")
                        close_check_limit_map[(host, market_name.strip())] = int(limit_str.strip())
        
        
        # add dummy log to trigger the check of last log's process qualification
        curDate = ''

        # use dummy date to trigger the judge, since the log is ended
        cleaned_logs.append({
            "date": "dummy",
        })

        for index, log in enumerate(cleaned_logs):

            date = log.get("date", "")
            message = log.get("message", "")
            hostname = log.get("hostname", "")
            
            if curDate != date:
                # the date changed or the log ended
                ## 检查是否有开市不正常或者闭市不正常的
                check_list = find_unqualified_process(expected_context)
                
                if not check_list or len(check_list) != 0:
                    for host, market, module, keyword in check_list:
                        # 特殊处理：如果一个机器日志在一个日志文件中，则只校验配置的机器开闭市流程
                        # 若不在（每个文件名为机器名称）则校验，只校验该机器的开闭市流程
                        if  hostname != '' and properties['oneLog'] != 'Y' and host != hostname: continue
                        if  hostname == '' and properties['oneLog'] != 'Y' and host not in source_log_path: continue
                        logObj = logs.get(keyword)
                        getDict('filtedLogs', keyword, context, host)
                        log_data = getDict('log_data', keyword, context,host)
                        front_extra=log_data[curDate]['extra']
                        if front_extra == None:
                            front_extra = ''
                        else:
                            front_extra = front_extra + ', '
                        groupFirstLevel(log_data, curDate, '', host, f"{front_extra}{market}{module}")

                # check scan thread`s close and stop log time limit     
                check_scan_module_timeout(close_time_context, close_check_limit_map, curDate, context)
                close_time_context.clear()

                
                expected_context.clear()
                
                if date == 'dummy':
                    assert index == len(cleaned_logs) - 1, "Dummy log should be the last one in the list"
                    break
                
                # renew the context
                expected_context = self.build_expected_context(host_market_map, logs)
                curDate = date
            
            # we have already clean the logs
            assert within_specified_time(message, holidays, properties) == True

            for callbackFunc in callbackFuncs:
                result = callbackFunc(message)
                if result == None:
                    continue
                if callbackFunc.__name__ == 'exceptionAll' and (expected_context.get((hostname, 'SHBondMkt', '', 'Received Eos message')) is True):
                    continue
                
                
                keywords = result.get(KEY_KEYWORDS)
                logObj = logs.get(keywords)
                # 开闭市流程校验
                check_process = logObj.get(KEY_CHECK_PROCESS)
                if check_process != None and check_process != "":
                    group2 = result[GROUP_KEY_LEVEL_2].split("-")
                    market = group2[0]
                    module = group2[1]
                    expected_context[(hostname, market, module, keywords)] = True
                    # print(f"DEBUG: process check passed for host={hostname}, market={market}, module={module}, keyword={keywords} based on log: {message}")
                    
                    # get keyword log time
                    parts = message.split()
                    time = parts[1]
                    close_time_context[(hostname, market, module, keywords)] = time
                    continue
                
                filtedLogNamePrefix = logObj.get(KEY_FILTED_LOGNAME_PREFIX)
                if filtedLogNamePrefix != None and filtedLogNamePrefix != '':
                    getDict('filtedLogs', keywords, context, hostname).append(message+'\n')
                parts = message.split()
                date = parts[0]
                time = parts[1]
                log_data = getDict('log_data', keywords, context, hostname)
                groupFirstLevel(log_data, date, time,hostname)
                if GROUP_KEY_LEVEL_2 in result:
                    groupSecondLevel(log_data, date, result[GROUP_KEY_LEVEL_2], time)

        main_title = f'日期: {curDate}\n\n'
        with open(statistics_file_path, 'a', encoding='utf-8') as statisticsWriter:
            statisticsWriter.write(main_title)

        for keyword in context:
            res = context.get(keyword)
            filtedLogs= res.get('filtedLogs')
            statistics_data= res.get('statistics_data')
            logObj = logs.get(keyword)
            filtedLogNamePrefix = logObj.get(KEY_FILTED_LOGNAME_PREFIX)
            check_process = logObj.get(KEY_CHECK_PROCESS)
            outputFilteredLog(filtedLogs, source_log_path, os.path.dirname(statistics_file_path), filtedLogNamePrefix)
            statistics_info = logObj.get(KEY_STATISTICS_INFO)

            for date, data in sorted(res.get('log_data').items(), reverse=True):
                if check_process is not None and check_process != '': 
                    statistics_data.append(
                            f"{date}  Market:{data['extra']}  {statistics_info}:{data['count']}\n")
                else:
                    statistics_data.append(
                            f"{date}  From:{min(data['start_time'], data['end_time'])}    To:{max(data['start_time'], data['end_time'])}  {statistics_info}:{data['count']}\n")     
                for groupKey, group_data in data['groupKeys'].items():
                        statistics_data.append(f"  {groupKey.ljust(40)}    From:{min(group_data['start_time'], group_data['end_time'])}    To:{max(group_data['start_time'], group_data['end_time'])}  :{group_data['count']}\n")
                
                statistics_data.append(f"{data['hostnameCount']}\n\n");
                
                analysisRes['code']=ERROR_CODE.get('exception')
                analysisRes['state'] =0
                if check_process is not None and check_process != '': 
                    analysisRes['reason'] ='{}Markets:{} {}:{}--hostCount:{}'.format(analysisRes['reason'], data['extra'], statistics_info,data['count'],len(data['hostnameCount']))
                else:
                    analysisRes['reason'] ='{}{}:{}--hostCount:{}'.format(analysisRes['reason'], statistics_info,data['count'],len(data['hostnameCount']))
                
                analysisRes['reason'] = analysisRes['reason'] +'  \n'
            
            # 保存统计结果
            with open(statistics_file_path, 'a', encoding='utf-8') as statisticsWriter:
                statisticsWriter.write(
                    '==========================================================================================================================================\n')
                statisticsWriter.writelines(statistics_data)
                statisticsWriter.write('\n')
            results[keyword]='\n'.join(str(item) for item in statistics_data)
        return results

def getDict(key, keywords, data,hostname):
    if keywords not in data:
        data[keywords] = {
                          'filtedLogs':[],
                          'statistics_data':[],
                          'log_data':defaultdict(lambda: {'count': 0, 'start_time': None, 'end_time': None,
                                                          'groupKeys': defaultdict(lambda: {'count': 0, 'start_time': None, 'end_time': None}),
                                                          'hostnameCount':{hostname:0}, 'extra': None}),

        }
    return data.get(keywords).get(key)

def regSearch(text, pattern, groundIdx):
    match_better = re.search(pattern, text)
    if match_better:
        return match_better.group(groundIdx)

def datetime_to_milliseconds(date_time_str):
    # 将字符串转换为 datetime 对象
    date_time_obj = datetime.strptime(date_time_str, '%Y-%m-%d %H:%M:%S')
    # 将 datetime 对象转换为时间戳（秒）
    timestamp = date_time_obj.timestamp()
    # 将时间戳转换为毫秒
    milliseconds = int(timestamp * 1000)
    return milliseconds

def within_specified_time(line, holidays, properties):
    '''
    1，排出节假日；2，排出start_analysis和end_analysis以外的内容（支持跨天配置）
    :param line:
    :param holidays:
    :param properties:
    :return:
    '''
    try:
        parts = line.split(' ')
        date_str = parts[0].strip()
        time_str = parts[1].strip()
        log_date = datetime.strptime(date_str, "%Y-%m-%d")
        
        # 兼容毫秒/微秒（. 或 ,）以及纯时间
        clean_time_str = time_str.split('.')[0].split(',')[0].strip()
        log_time = datetime.strptime(clean_time_str, "%H:%M:%S").time()

        start_time_str = properties['start_analysis'].strip()
        end_time_str = properties['end_analysis'].strip()
        if ' ' in start_time_str:
            start_time_str = start_time_str.split(' ')[1].strip()
        if ' ' in end_time_str:
            end_time_str = end_time_str.split(' ')[1].strip()

        start_time = datetime.strptime(start_time_str.split('.')[0].split(',')[0], '%H:%M:%S').time()
        end_time = datetime.strptime(end_time_str.split('.')[0].split(',')[0], '%H:%M:%S').time()

        # 1. 节假日和周末判断
        if properties.get('onlyWeekDay') == 'Y':
            if log_date.weekday() >= 5 or date_str in holidays:
                return False
        else:
            if date_str in holidays:
                return False

        # 2. 时间范围判断（支持跨天，如 start_analysis 23:00:00, end_analysis 16:30:00）
        is_cross_day = start_time > end_time

        if properties.get('check_today') == 'Y':
            today = datetime.now().date()
            if is_cross_day:
                start_dt = datetime.combine(today - timedelta(days=1), start_time)
            else:
                start_dt = datetime.combine(today, start_time)
            end_dt = datetime.combine(today, end_time)
            log_dt = datetime.combine(log_date.date(), log_time)
            return start_dt <= log_dt <= end_dt
        else:
            if is_cross_day:
                return log_time >= start_time or log_time <= end_time
            else:
                return start_time <= log_time <= end_time
    except (IndexError, ValueError):
        return False

def groupFirstLevel(log_data, groupKeyLevel1, time,hostname, extra = None):
    if log_data[groupKeyLevel1]['start_time'] == None or time < log_data[groupKeyLevel1]['start_time']:
        log_data[groupKeyLevel1]['start_time'] = time
    if log_data[groupKeyLevel1]['end_time'] == None or time > log_data[groupKeyLevel1]['end_time']:
        log_data[groupKeyLevel1]['end_time'] = time
    log_data[groupKeyLevel1]['count'] += 1
    log_data[groupKeyLevel1]['hostnameCount'][hostname] = (log_data[groupKeyLevel1]['hostnameCount'].get(hostname, 0) + 1)
    if extra != None:
        log_data[groupKeyLevel1]['extra'] = extra

def groupSecondLevel(log_data, groupKeyLevel1, groupKeyLevel2, time):
    group_data = log_data[groupKeyLevel1]['groupKeys'][groupKeyLevel2]
    if group_data['start_time'] == None or time < group_data['start_time']:
        group_data['start_time'] = time
    if group_data['end_time'] == None or time > group_data['end_time']:
        group_data['end_time'] = time
    group_data['count'] += 1

# 保存过滤后的日志内容
def outputFilteredLog(filtedLogs=[], source_log_path='', log_dir='', logNamePrefix=None):
    if len(filtedLogs)>0:
        file_name = os.path.basename(source_log_path)
        filter_dir = os.path.join(log_dir,'filter')
        if not os.path.exists(filter_dir):
            os.mkdir(filter_dir)
        filted_log_path = os.path.join(filter_dir, f'{logNamePrefix}_' + file_name)
        with open(filted_log_path, 'w') as logWriter:
            logWriter.writelines(filtedLogs)

# 根据配置后缀决定检查哪些模块
def get_market_module(config_str):
    market, modules = config_str.strip().split(":")
    if modules == None or modules == '':
        return market.strip(), ["RealTime", "Rebuild", "Scan", "Persist"]
        
    elif "1" == modules:
        return market.strip(), ["RealTime", "Rebuild", "Scan", "Persist"]
    
    elif "2" == modules:
        return market.strip(), ["RealTime", "Persist"]
        
    else:
        # 非1、2，默认检查4个
        return market.strip(), ["RealTime", "Rebuild", "Scan", "Persist"]

    
def find_unqualified_process(data):
    if data is None:  
        return None
    return [
        key_tuple 
        for key_tuple, is_finished in data.items() if is_finished is False
    ]

def check_scan_module_timeout(close_time_context, close_check_limit_map, curDate, context):
    """
    检查指定主机和市场的 Scan 模块，从停止到完全关闭是否超出了配置的时间阈值。
    """
    if curDate == '':
        return
        
    for (host, marketName), limit_sec in close_check_limit_map.items():
        try:
            t_stop_str = close_time_context.get((host, marketName, 'Scan', 'has been stopped'))
            t_finish_str = close_time_context.get((host, marketName, 'Scan', 'close finish'))
            
            if t_stop_str and t_finish_str and isinstance(t_stop_str, str) and isinstance(t_finish_str, str):
                time_format = "%H:%M:%S.%f" 
                
                t_stop = datetime.strptime(t_stop_str, time_format)
                t_finish = datetime.strptime(t_finish_str, time_format)
                diff_seconds = abs((t_finish - t_stop).total_seconds())
                
                if diff_seconds > limit_sec:
                    getDict('filtedLogs', 'Scan timeout', context, host)
                    timeout_log_data = getDict('log_data', 'Scan timeout', context, host)
                    front_extra = ''
                    if curDate in timeout_log_data and timeout_log_data[curDate].get('extra'):
                        front_extra = timeout_log_data[curDate]['extra'] + ', '
                        
                    groupFirstLevel(timeout_log_data, curDate, '', host, f"{front_extra}{host} {marketName}")
                    
        except Exception as e:
            pass

'''
从source_log_path中过滤出不在exclude_keywords范围内的日志内容
'''
def exclude(source_log_path, excludePatternsStr, excluded_file_path, holidays, properties,analysisRes):
    excludePatterns={}
    if  excludePatternsStr:
        excludePatterns=eval(excludePatternsStr)
    else:
        return
    filtedLogs = []
    count=0
    with open(source_log_path, 'r') as fileReader:
        lines = fileReader.readlines()
        excludeMsg={}
        for lineJsonStr in lines:
            lineJson = json.loads(lineJsonStr)
            # wrMessage={"hostname":hostname,"hostip":hostip,"message":message}
            line = lineJson.get("message")
            hostname=lineJson.get("hostname")
            if within_specified_time(line, holidays, properties) or 'Exception' in line:
                for pattern in excludePatterns:
                    matchRe=re.search(pattern, line)
                    if matchRe:
                        count=count+1
                        lineMsg=matchRe.group()
                        if lineMsg in excludeMsg:
                            excludeMsg[lineMsg]['count']= excludeMsg[lineMsg]['count']+1
                            if  hostname in  excludeMsg[lineMsg]['hosts']:
                                excludeMsg[lineMsg]['hosts'][hostname]= excludeMsg[lineMsg]['hosts'][hostname]+1
                            else:
                                excludeMsg[lineMsg]['hosts'][hostname] = 1
                        else:
                            excludeMsg[lineMsg]= {'count':1,'name':excludePatterns[pattern],'hosts':{hostname:1}}
                        break
        reason=[]
        for key in  excludeMsg:
            filtedLogs.append(excludeMsg[key]['name']+"---"+key+" : count="+str(excludeMsg[key]['count'])+'\nhosts:'+str( excludeMsg[key]['hosts'])+'\n')
            reason.append(excludeMsg[key]['name']+"-:-"+key+": count="+str(excludeMsg[key]['count'])+'\nhostCount:'+str(len(excludeMsg[key]['hosts']))+'\n')

    with open(excluded_file_path, 'w') as logWriter:
        logWriter.writelines(filtedLogs)
    if len(filtedLogs)>0:
        analysisRes['code']=ERROR_CODE.get('unknown_exception')
        analysisRes['state'] = 0
        if len(reason)>200:
            reason=reason[:195]+'......'
        analysisRes['reason'] =analysisRes['reason'] +"--自定义异常--count="+str(count)+'---'+str(reason)


# 检查开市阶段四个模块启动
def check_market_open(line):
    matchStr = None
    if '] open finish' in line: matchStr = 'open finish'
    elif '] start' in line: matchStr = 'start'
    
    if matchStr is not None:
        try:
            if 'SHBondMkt' in line and 'RealTime]' in line:
                market, *others = regSearch(line, r'--- \[(.*?)\]', 1).split()
                module = 'RealTime'
            elif 'SHBondMkt' in line and 'Persist]' in line:
                market, *others = regSearch(line, r'--- \[(.*?)\]', 1).split()
                module = 'Persist'
            else:
                market, module, *others = regSearch(line, r'--- \[(.*?)\]', 1).split()
            return {KEY_KEYWORDS:matchStr, GROUP_KEY_LEVEL_2: f"{market}-{module}"}
        except Exception:
            return

# 检查数据集群登录和订阅成功
def login(line):
    matchStr = None
    if 'Send login message successful' in line: 
        matchStr = 'Send login message successful'
    elif 'Login successful' in line:
        matchStr = 'Login successful'
    elif 'Subscribe successful' in line:
        matchStr = 'Subscribe successful'
    
    if matchStr != None:    
        return {KEY_KEYWORDS: matchStr, GROUP_KEY_LEVEL_2: "SHBondMkt-"}

# 检查数据集群接收到Eos消息
def receiveEos(line):
    matchStr = 'Received Eos message'
    if matchStr in line:
        return {KEY_KEYWORDS: matchStr, GROUP_KEY_LEVEL_2: "SHBondMkt-"}

# 检查闭市阶段四个模块关闭
def check_market_close(line):
    matchStr = None
    if '] close finish' in line: matchStr = 'close finish'
    elif '] has been stopped' in line: matchStr = 'has been stopped'
    
    if matchStr is not None:
        try :
            if 'SHBondMkt' in line and 'RealTime]' in line:
                market, *others = regSearch(line, r'--- \[(.*?)\]', 1).split()
                module = 'RealTime'
            elif 'SHBondMkt' in line and 'Persist]' in line:
                market, *others = regSearch(line, r'--- \[(.*?)\]', 1).split()
                module = 'Persist'
            else:
                market, module, *others = regSearch(line, r'--- \[(.*?)\]', 1).split()
            return {KEY_KEYWORDS:matchStr, GROUP_KEY_LEVEL_2: f"{market}-{module}"}
        except Exception:
            return

def userAccess1(line):
    matchStr='key generate failed'
    if matchStr in line:
        categoryList = regSearch(line, r'key generate failed:\s*([^"]+)', 1)
        return {GROUP_KEY_LEVEL_2: categoryList, KEY_KEYWORDS:matchStr}
def userAccess2(line):
    matchStr='auth error'
    if matchStr in line or 'Auth failed' in line:
        return {KEY_KEYWORDS:matchStr}

# 与上游连接超时 
def timeout(line):
    if 'data is timeout' in line:
        market = regSearch(line, r'---(.*?)data is timeout', 1).strip()
        return {GROUP_KEY_LEVEL_2: market, KEY_KEYWORDS:'timeout'}
    elif 'send logon timeout' in line:
        market = regSearch(line, r'---(.*?)send logon timeout', 1).strip()
        return {GROUP_KEY_LEVEL_2: market, KEY_KEYWORDS:'timeout'}

# 上游未回补到数据
def discard(line):
    matchStr = 'discarded'
    if matchStr in line:
        return {KEY_KEYWORDS: matchStr}

# 丢包统计    
def lost(line):
    matchStr = 'lost'
    if matchStr in line:
        category = None
        if '[TopicMessage]msgType' in line:
            category =  regSearch(line, r'\[TopicMessage\]msgType(.*?)realtime msg lost', 1).strip()
        elif '[lddsmsg]category' in line:
            category = regSearch(line, r'\[lddsmsg\]category(.*?)realtime msg lost', 1).strip()
        elif 'channelNo' in line:
            category = regSearch(line, r'channelNo(.*?)losted', 1).strip()
        if category != None:
            return {GROUP_KEY_LEVEL_2: 'category:' + category, KEY_KEYWORDS: matchStr}

# 地址切换
def ipSwitch(line):
    matchStr = 'ipSwitch to:'
    if matchStr in line:
        part = line.split(matchStr)
        ip = part[1].strip()
        return {GROUP_KEY_LEVEL_2: ip, KEY_KEYWORDS: 'ipSwitch'}

# 主题状态查询异常
def topicStatusErr(line): 
    matchStr = 'Topic status error'
    if matchStr in line:
        topic =  regSearch(line, r'Topic:(.*?)Description', 1).strip()
        return {GROUP_KEY_LEVEL_2: topic, KEY_KEYWORDS: 'ipSwitch'}

# 主题数据校验异常
def topicDataCheckErr1(line):
    matchStr = 'validCheckSum'
    if matchStr in line:
        return  {KEY_KEYWORDS: matchStr}
def topicDataCheckErr2(line):
    matchStr = 'excepted msgSeq'
    if matchStr in line:
        return  {KEY_KEYWORDS: matchStr}
def topicDataCheckErr3(line):
    matchStr = 'Message length error'
    if matchStr in line:
        return  {KEY_KEYWORDS: matchStr}

# 其他异常
def exceptionAll(line):
    matchStr = 'Exception'
    if matchStr in line:
            return  {KEY_KEYWORDS: matchStr}
        
# 订阅失败
def lddsSubErr(line):
    pattern = r'subscribe .*? error'
    if re.search(pattern, line):
        category = regSearch(line, r'subscribe(.*?)error', 1).strip()
        return {GROUP_KEY_LEVEL_2: category, KEY_KEYWORDS: 'subscribe * error'}

def subSendErr(line):
    matchStr = 'Send subscribe request failed'
    if matchStr in line:
        topic =  regSearch(line, r'Send subscribe request failed. Topic:\s*([^"]+)', 1).strip()
        return {GROUP_KEY_LEVEL_2: topic, KEY_KEYWORDS: matchStr}
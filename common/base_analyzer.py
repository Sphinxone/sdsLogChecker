# -*- coding: utf-8 -*-
import os
import re
import time
import json
from datetime import datetime
from collections import defaultdict
from utils.timeUtils import within_specified_time
from common.constants import *

class BaseLogAnalyzer:
    ####### Init #######
    def __init__(self, properties):
        self.properties = properties
        self.holidays = properties.get('holiday', [])
        self.logs = {}

    ####### Properties Loader #######
    def load_rules(self):
        self.logs.clear()
        rule_groups = {}
        for key, value in self.properties.items():
            parts = key.split('.')
            if len(parts) >= 3 and parts[0] in ('alarm', 'check'):
                alarm, rule_idx, attr_name = parts[0], parts[1], parts[2]
                rule_id = f"{alarm}.{rule_idx}"
                if rule_id not in rule_groups:
                    rule_groups[rule_id] = {
                        'alarm': alarm,
                        'index': int(rule_idx) if rule_idx.isdigit() else rule_idx,
                        'rule_id': rule_id
                    }
                rule_groups[rule_id][attr_name] = value

        sorted_rules = sorted(
            rule_groups.values(),
            key=lambda r: (0 if r['alarm'] == 'alarm' else 1, r['index'] if isinstance(r['index'], int) else 999)
        )

        for rule in sorted_rules:
            rule_id = rule['rule_id']
            alarm = rule['alarm']
            keyword = rule.get('keyword', '')
            if not keyword: continue

            stat_info = rule.get('statisticsInfo', '')
            if stat_info and not stat_info.endswith('条数'):
                stat_info += '条数'

            rule_obj = {
                'rule_id': rule_id,
                'rule_type': alarm,
                KEY_KEYWORDS: keyword,
                KEY_THRESHOLD: int(rule.get('threshold', 1)),
                KEY_STATISTICS_INFO: stat_info,
                KEY_FILTED_LOGNAME_PREFIX: rule.get('filtedLogNamePrefix', ''),
                KEY_CHECK_PROCESS: rule.get('requireProcess', 'false'),
                KEY_TIME_RANGE: rule.get(KEY_TIME_RANGE, rule.get('timeRange', '')).strip(),
                'compiled_pattern': re.compile(keyword)
            }
            # same keyword is not allow 
            if keyword not in self.logs:
                self.logs[keyword] = rule_obj


    ####### Log Parser #######
    def clean_and_parse_logs(self, raw_lines):
        cleaned_logs = []
        orgin_keywords = set(self.logs.keys())
        target_keywords = []
        for kw in orgin_keywords:
            try:
                re.compile(kw)
                target_keywords.append(f"(?:{kw})")
            except re.error:
                target_keywords.append(f"(?:{re.escape(kw).replace(r'*', '.*?')})")
        
        if not target_keywords:
            pattern = None
        else:
            pattern = re.compile('|'.join(keyword for keyword in target_keywords))

        for line_str in raw_lines:
            line_str = line_str.strip()
            if not line_str: continue

            if pattern and not pattern.search(line_str):
                continue
                
            line_json = json.loads(line_str)
            message = line_json.get("message", "").strip()
            hostname = line_json.get("hostname", "")                

            if not message:
                continue

            if not within_specified_time(message, self.holidays, self.properties):
                continue

            parts = message.split(' ', 2)
            log_date = parts[0] if len(parts) > 0 else ""
            log_time = parts[1] if len(parts) > 1 else ""

            cleaned_logs.append({
                "raw_json_str": line_str,
                "hostname": hostname,
                "message": message,
                "date": log_date,
                "time": log_time
            })
        return cleaned_logs[::-1]

    def groupFirstLevel(self, log_data, groupKeyLevel1, time, hostname):
        if log_data[groupKeyLevel1]['start_time'] == None or time < log_data[groupKeyLevel1]['start_time']:
            log_data[groupKeyLevel1]['start_time'] = time
        if log_data[groupKeyLevel1]['end_time'] == None or time > log_data[groupKeyLevel1]['end_time']:
            log_data[groupKeyLevel1]['end_time'] = time
        log_data[groupKeyLevel1]['count'] += 1
        log_data[groupKeyLevel1]['hostnameCount'][hostname] = (log_data[groupKeyLevel1]['hostnameCount'].get(hostname, 0) + 1)

    def groupSecondLevel(self, log_data, groupKeyLevel1, groupKeyLevel2, time):
        group_data = log_data[groupKeyLevel1]['groupKeys'][groupKeyLevel2]
        if group_data['start_time'] == None or time < group_data['start_time']:
            group_data['start_time'] = time
        if group_data['end_time'] == None or time > group_data['end_time']:
            group_data['end_time'] = time
        group_data['count'] += 1

    # 保存过滤后的日志内容
    def outputFilteredLog(self, filtedLogs, source_log_path, log_dir, logNamePrefix):
        if len(filtedLogs)>0:
            file_name = os.path.basename(source_log_path)
            filter_dir = os.path.join(log_dir,'filter')
            if not os.path.exists(filter_dir):
                os.makedirs(filter_dir)
            filted_log_path = os.path.join(filter_dir, f'{logNamePrefix}_' + file_name)
            with open(filted_log_path, 'w') as logWriter:
                logWriter.writelines(filtedLogs)

    def getDict(self, key, keywords, data, hostname):
        if keywords not in data:
            data[keywords] = {'filtedLogs': [],
                              'statistics_data': [],
                              'log_data': defaultdict(lambda: {'count': 0, 'start_time': None, 'end_time': None,
                                                              'groupKeys': defaultdict(lambda: {'count': 0, 'start_time': None, 'end_time': None}),
                                                              'hostnameCount': {}})
                              }
        return data.get(keywords).get(key)
    
    
    def regSearch(text, pattern, groundIdx):
        match_better = re.search(pattern, text)
        if match_better:
            return match_better.group(groundIdx)
        
    
    def analysisOneLogFile(self, cleaned_logs, source_log_path, statistics_file_path, analysisRes):
        """留给子类实现：核心的单文件分析逻辑"""
        raise NotImplementedError("子类必须实现具体的分析逻辑")

    def batchAnalysisLog(self):
        start_time = time.time()
        self.load_rules()
        
        source_output_dir = self.properties.get('source_output_dir', '') 
        analysized_output_dir = self.properties.get('analysized_output_dir', '') 
        analysisRes={'ip':str(self.properties.get('host_ip', '')),'file_name':str(self.properties.get('soure_log_file_name', '')),'reason':'','code':ERROR_CODE.get('SUCCESS'),'state':1}
        
        if not os.path.exists(analysized_output_dir):
            os.makedirs(analysized_output_dir)
        
        print(f"INFO: start to analysis files in {source_output_dir}. \n")

        for logname in os.listdir(source_output_dir):
            if not logname.endswith('.txt'):
                print(f"WARNING: skip file {logname} since it's not a txt file.")
                continue

            if self.properties.get('oneLog') == 'Y':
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

            cleaned_logs = self.clean_and_parse_logs(log_lines)
            if cleaned_logs is None or len(cleaned_logs) == 0:
                print(f"INFO: skip file {logname} since no log lines are within the specified time range and not in holidays.")
                # 防止跳过导致requireProcess为true项检查不到
                cleaned_logs = [{
                    "hostname": "",
                    "message": f"{today} 00:00:00.000",
                    "date": today,
                    "time": "00:00:00"
                }]
            
            print(f"INFO: start to analysis file {logname} with {len(cleaned_logs)} cleaned log lines.")

            log_name_with_extension = os.path.basename(source_log_path)
            machine_name, file_extension = os.path.splitext(log_name_with_extension)
            analysize_result_dir = analysized_output_dir + "/" + machine_name
            
            if not os.path.exists(analysize_result_dir):
                os.makedirs(analysize_result_dir)
            
            statistics_file_path = os.path.join(analysize_result_dir, f"statistics_{machine_name}.txt")
            print(str(datetime.now()) + "--analysis: " + machine_name + " start!")
            with open(statistics_file_path, 'w') as file:
                file.write('')
            
            self.analysisOneLogFile(cleaned_logs, source_log_path, statistics_file_path, analysisRes)

            print(str(datetime.now()) + "--analysis: " + machine_name + " end!")
            
        end_time = time.time()
        print(f"analysize finished in {end_time - start_time :.2f}s")
        return analysisRes
    
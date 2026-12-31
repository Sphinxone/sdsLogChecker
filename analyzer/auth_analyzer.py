# -*- coding: utf-8 -*-
import os
import re
from datetime import datetime
from common.base_analyzer import BaseLogAnalyzer
from common.constants import *
from utils.timeUtils import within_specified_time,is_within_time_range

class AuthLogAnalyzer(BaseLogAnalyzer):

    def build_expected_context(self, logs=None):
        template = {}
        logs = logs if logs is not None else self.logs
        
        # 提取配置的机器列表与需要流程校验的 keywords
        hosts = [v.replace("host_", "") for k, v in self.properties.items() if k.startswith(IPHOST_PREFIX)]
        process_keywords = [
            kw for kw, rule in logs.items()
            if str(rule.get(KEY_CHECK_PROCESS, '')).lower() == 'true'
        ]

        for host in hosts:
            for kw in process_keywords:
                template[(host, kw)] = False

        # now we have a template dict with all the expected (host, market), initial value is False# 字典推导式构建 {(host, keyword): False}
        return template
    
    def find_unqualified_process(self, data):
        if data is None:  
            return None
        return [
            key_tuple 
            for key_tuple, is_finished in data.items() if is_finished is False
        ]
    
    def base_fun(self, line):
        parts = line.split()
        line_time = parts[1] if len(parts) > 1 else ''
        for keyword, rule_obj in self.logs.items():
            pattern = rule_obj.get('compiled_pattern')
            match = pattern.search(line) if pattern else re.search(keyword, line)
            if match:
                time_range = rule_obj.get(KEY_TIME_RANGE, '')
                if time_range and not is_within_time_range(line_time, time_range):
                    continue
                res = {KEY_KEYWORDS: keyword}
                # 仅当规则中包含捕获组 (\S+) 时，才提取用户名并 strip()
                if match.groups():
                    res[GROUP_KEY_LEVEL_2] = match.group(1).strip()
                return res
        return None

    def check_alarm_triggered(self, logObj, data):
        """
        在遍历统计结果时，统一判定是否触发红灯告警
        :param logObj: 当前规则对象
        :param data: 当日该规则的统计数据字典（包含 count, groupKeys, hostnameCount 等）
        :return: bool 是否触发告警
        """
        alarm_type = logObj.get('rule_type')
        if alarm_type != 'alarm':
            return False

        threshold = int(logObj.get(KEY_THRESHOLD, 1))
        is_process_check = str(logObj.get(KEY_CHECK_PROCESS, '')).lower() == 'true'

        # 流程缺失类告警 (requireProcess 为 true) 或者 出现单条告警
        if is_process_check or threshold == 1:
            return data['count'] >= threshold

        user_groups = data.get('groupKeys', {})
        if user_groups:
            # 多用户维度：单人达到 threshold 次，且这类用户累计达到 threshold 个
            exceeded_users = [
                user for user, u_data in user_groups.items()
                if u_data['count'] >= threshold
            ]
            return len(exceeded_users) >= threshold
        return False

    def analysisOneLogFile(self, cleaned_logs, source_log_path, statistics_file_path, analysisRes):
        context = {}
        results = {}
        expected_context = {}
        callbackFuncs = [self.base_fun]
        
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
                ## 检查是否有应出现的日志但未出现的
                check_list = self.find_unqualified_process(expected_context)
                
                if not check_list and len(check_list) != 0:
                    for host, keyword in check_list:
                        # 特殊处理：如果一个机器日志在一个日志文件中，则只校验配置的机器开闭市流程
                        # 兼容本地日志处理，无hostname的情况
                        if  hostname != '' and self.properties['oneLog'] != 'Y' and host != hostname: continue
                        if  hostname == '' and self.properties['oneLog'] != 'Y' and host not in source_log_path: continue
                        logObj = self.logs.get(keyword)
                        self.getDict('filtedLogs', keyword, context, host)
                        log_data = self.getDict('log_data', keyword, context,host)
                        self.groupFirstLevel(log_data, curDate, '', host)
                
                expected_context.clear()
                
                if date == 'dummy':
                    assert index == len(cleaned_logs) - 1, "Dummy log should be the last one in the list"
                    break
                
                # renew the context
                expected_context = self.build_expected_context(self.logs)
                curDate = date
            
            # we have already clean the logs
            assert within_specified_time(message, self.holidays, self.properties) == True

            for callbackFunc in callbackFuncs:
                result = callbackFunc(message)
                if result == None:
                    continue

                keywords = result.get(KEY_KEYWORDS)
                logObj = self.logs.get(keywords)
                # 流程校验 (requireProcess 为 true)
                check_process = logObj.get(KEY_CHECK_PROCESS)
                if check_process != None and str(check_process).lower() == 'true':
                    expected_context[(hostname, keywords)] = True
                    break
                
                filtedLogNamePrefix = logObj.get(KEY_FILTED_LOGNAME_PREFIX)
                if filtedLogNamePrefix != None and filtedLogNamePrefix != '':
                    self.getDict('filtedLogs', keywords, context, hostname).append(message+'\n')
                parts = message.split()
                date = parts[0]
                time = parts[1]
                log_data = self.getDict('log_data', keywords, context, hostname)
                self.groupFirstLevel(log_data, date, time,hostname)
                if GROUP_KEY_LEVEL_2 in result:
                    self.groupSecondLevel(log_data, date, result[GROUP_KEY_LEVEL_2], time)
                break

        main_title = f'日期: {curDate}\n\n'
        with open(statistics_file_path, 'a', encoding='utf-8') as statisticsWriter:
            statisticsWriter.write(main_title)

        for keyword in context:
            res = context.get(keyword)
            filtedLogs= res.get('filtedLogs')
            statistics_data= res.get('statistics_data')
            logObj = self.logs.get(keyword)
            filtedLogNamePrefix = logObj.get(KEY_FILTED_LOGNAME_PREFIX)
            check_process = logObj.get(KEY_CHECK_PROCESS)
            self.outputFilteredLog(filtedLogs, source_log_path, os.path.dirname(statistics_file_path), filtedLogNamePrefix)
            statistics_info = logObj.get(KEY_STATISTICS_INFO)

            for date, data in sorted(res.get('log_data').items(), reverse=True):
                if check_process is not None and str(check_process).lower() == 'true': 
                    statistics_data.append(
                            f"{date}  {statistics_info}:{data['count']}\n")
                else:
                    statistics_data.append(
                            f"{date}  From:{min(data['start_time'], data['end_time'])}    To:{max(data['start_time'], data['end_time'])}  {statistics_info}:{data['count']}\n")     
                for groupKey, group_data in data['groupKeys'].items():
                        statistics_data.append(f"  {groupKey.ljust(40)}    From:{min(group_data['start_time'], group_data['end_time'])}    To:{max(group_data['start_time'], group_data['end_time'])}  :{group_data['count']}\n")
                
                statistics_data.append(f"{data['hostnameCount']}\n\n");
                
                # 是否亮红灯告警
                if self.check_alarm_triggered(logObj, data):
                    analysisRes['code'] = ERROR_CODE.get('exception')
                    analysisRes['state'] = 0
                    analysisRes['reason'] = '{}{}:{}--hostCount:{}  \n'.format(
                        analysisRes['reason'], statistics_info, data['count'], len(data['hostnameCount'])
                    )
            
            # 保存统计结果
            with open(statistics_file_path, 'a', encoding='utf-8') as statisticsWriter:
                statisticsWriter.write(
                    '==========================================================================================================================================\n')
                statisticsWriter.writelines(statistics_data)
                statisticsWriter.write('\n')
            results[keyword]='\n'.join(str(item) for item in statistics_data)
        return results
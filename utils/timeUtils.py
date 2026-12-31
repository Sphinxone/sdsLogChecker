from datetime import datetime, timedelta


def within_specified_time(line, holidays, properties):
    '''
    1，排出节假日；2，排出start_analysis和end_analysis以外的内容
    :param line:
    :param holidays:
    :param properties:
    :return:
    '''
    try:
        date_str = line.split(' ')[0]
        time_str = line.split(' ')[1]
        log_date = datetime.strptime(date_str, "%Y-%m-%d")
        # log_time = datetime.strptime(time_str, "%H:%M:%S,%F")
        log_time = datetime.strptime(time_str, "%H:%M:%S.%f").time()
        start_time = datetime.strptime(properties['start_analysis'], '%H:%M:%S').time()
        end_time = datetime.strptime(properties['end_analysis'], '%H:%M:%S').time()
        isCross = start_time > end_time
        
        if properties['check_today'] == 'Y':
            if isCross:
                raise Exception("when check_today is Y, start_analysis cannot be later than end_analysis")
            today = datetime.now().date()
            if log_date.date() != today:
                return False
            
        if isCross:
            inTime = log_time >= start_time or log_time <= end_time
        else:
            inTime = start_time <= log_time <=end_time
        if properties['onlyWeekDay'] =='Y':
            return inTime and (log_date.weekday() < 5 and date_str not in holidays)
        else:
            return inTime and (date_str not in holidays) 
    except (IndexError, ValueError):
        return False

def is_within_time_range(time_str, time_range):
    """
    判断 time_str (如 '09:30:00.123') 是否在指定的时间范围 (如 '09:00:00-15:30:00') 内
    支持逗号分隔的多个时间段（如 '09:00:00-11:30:00,13:00:00-15:30:00'）
    使用 datetime 转换为 time 对象进行时间大小比较
    """
    try:
        if not time_range or not time_range.strip():
            return False

        t_str = time_str.split(' ')[-1].split('.')[0].split(',')[0].strip()
        cur_time = datetime.strptime(t_str, "%H:%M:%S").time()

        for single_range in time_range.split(','):
            single_range = single_range.strip()
            if not single_range:
                continue
            start_str, end_str = single_range.split('-')
            start_time = datetime.strptime(start_str.strip(), "%H:%M:%S").time()
            end_time = datetime.strptime(end_str.strip(), "%H:%M:%S").time()

            if start_time <= end_time:
                if start_time <= cur_time <= end_time:
                    return True
            else:
                # 兼容跨天时间段（如 23:00:00-06:00:00）
                if cur_time >= start_time or cur_time <= end_time:
                    return True
        return False
    except Exception:
        return False
    
# 将%Y-%m-%d %H:%M:%S格式的时间字符串转换为毫秒时间戳
def datetime_to_milliseconds(date_time_str):
    # 将字符串转换为 datetime 对象
    date_time_obj = datetime.strptime(date_time_str, '%Y-%m-%d %H:%M:%S')
    # 将 datetime 对象转换为时间戳（秒）
    timestamp = date_time_obj.timestamp()
    # 将时间戳转换为毫秒
    milliseconds = int(timestamp * 1000)
    return milliseconds


def get_today_download_time(start_time_str, end_time_str):
    start_time_str = start_time_str.strip()
    end_time_str = end_time_str.strip()

    try:
        start_t = datetime.strptime(start_time_str, "%H:%M:%S").time()
    except ValueError:
        raise ValueError(f"start_download 的值 [{start_time_str}] 不是有效的 %H:%M:%S 格式！请修正配置。")
        
    try:
        end_t = datetime.strptime(end_time_str, "%H:%M:%S").time()
    except ValueError:
        raise ValueError(f"end_download 的值 [{end_time_str}] 不是有效的 %H:%M:%S 格式！请修正配置。")

    today = datetime.now().date()
    end_dt = datetime.combine(today, end_t)
    
    # 跨天
    if start_t > end_t:
        start_dt = datetime.combine(today - timedelta(days=1), start_t)
    else:
        start_dt = datetime.combine(today, start_t)
    return int(start_dt.timestamp() * 1000), int(end_dt.timestamp() * 1000)




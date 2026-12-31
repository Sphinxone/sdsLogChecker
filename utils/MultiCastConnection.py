import socket,struct
import json
from datetime import datetime,time
# 定义组播地址和端口
def multiCastConnection(localIp):
    # 创建 socket UDP套接字
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    # 设置套接字选项，允许将本地端口绑定到非本地地址
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    #本地网卡接口
    ipaddress=localIp
    #绑定本地网卡接口 用于发送组播
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ipaddress))
    return sock

# 发送数据
def sendMesssage(message,localIp,multicast_group,port):
    sock=multiCastConnection(localIp)
    print('发送组播数据：{}'.format(message))
    sock.sendto(messageToldds(message), (multicast_group, port))
    # 关闭套接字
    sock.close()

def messageToldds(message):
    mesStr=json.dumps(message)
    mesBytes=mesStr.encode('utf-8')
    now = datetime.now()
    now_stamp = int(now.timestamp() * 1000)
    zero_stamp = int(datetime.combine(now, time(00, 00, 00)).timestamp() * 1000)
    stamp=now_stamp-zero_stamp
    # 协议头(312403),数据长度,产品类别(1：监控数据) ,消息类型(100004:状态监控消息) ,序列号 ,时间戳 ,接收时间 ,发送时间 ,标识位 ,数据源标识
    lddsHead=[312403,(len(mesBytes)+40),1,100004,0,stamp,0,stamp,0,0]
    resBytes=[]
    for i in lddsHead:
        resBytes.extend(i.to_bytes(4,'big'))
    resBytes.extend(mesBytes)
    result=bytes(resBytes)
    return result
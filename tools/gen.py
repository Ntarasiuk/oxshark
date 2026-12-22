#!/usr/bin/env python3
"""Writes the synthetic capture behind the README's timings.

usage: tools/gen.py OUT.pcap PACKETS
"""
import struct,random,sys
random.seed(1); n=int(sys.argv[2]); out=open(sys.argv[1],'wb',1<<24)
out.write(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,262144,1))
eth=b'\x02\0\0\0\0\x01\x02\0\0\0\0\x02\x08\0'
flows=[]
ts=1700000000*10**6
def ip(p,s,d,pr): return struct.pack('>BBHHHBBHII',0x45,0,20+len(p),random.getrandbits(16),0x4000,64,pr,0,s,d)+p
req=b'GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: bench\r\n\r\n'
def tcp(sp,dp,seq,ack,fl,p): return struct.pack('>HHIIBBHHH',sp,dp,seq&0xffffffff,ack&0xffffffff,0x50,fl,65000,0,0)+p
def w(p):
    global ts
    ts+=random.randint(1,50); p=eth+p
    out.write(struct.pack('<IIII',ts//10**6,ts%10**6,len(p),len(p))+p)
c=0
while c<n:
    k=random.randrange(100)
    if k<8 or len(flows)<200:
        f=[0x0a000000+random.randrange(5000),0xc0a80000+random.randrange(200),random.randrange(20000,60000),random.choice([80,80,443,8080,22]),1000,5000]
        w(ip(tcp(f[2],f[3],f[4],0,2,b''),f[0],f[1],6)); w(ip(tcp(f[3],f[2],f[5],f[4]+1,18,b''),f[1],f[0],6)); f[4]+=1;f[5]+=1; w(ip(tcp(f[2],f[3],f[4],f[5],16,b''),f[0],f[1],6)); c+=3
        if len(flows)<2000: flows.append(f)
        else: flows[random.randrange(2000)]=f
    elif k<18:
        q=struct.pack('>HHHHHH',random.getrandbits(16),0x100,1,0,0,0)+b'\x07example\x03com\0\0\x01\0\x01'
        w(ip(struct.pack('>HHHH',random.randrange(1024,65535),53,8+len(q),0)+q,0x0a000000+random.randrange(5000),0x08080808,17)); c+=1
    else:
        f=random.choice(flows)
        if f[3]==80:
            w(ip(tcp(f[2],f[3],f[4],f[5],24,req),f[0],f[1],6)); f[4]+=len(req)
            body=b'x'*random.randrange(100,4000); r=b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n'%len(body)+body
            for i in range(0,len(r),1448): s=r[i:i+1448]; w(ip(tcp(f[3],f[2],f[5],f[4],24,s),f[1],f[0],6)); f[5]+=len(s); c+=1
            c+=1
        else:
            s=b'\x99'*random.randrange(40,1448); w(ip(tcp(f[3],f[2],f[5],f[4],24,s),f[1],f[0],6)); f[5]+=len(s); c+=1

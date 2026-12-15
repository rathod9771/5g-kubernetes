/* Synthetic 4-datagram echo, no external network targets. */
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
static void require(int ok,const char *what){if(!ok){perror(what);exit(1);}}
static struct sockaddr_in addr(const char *ip,unsigned port){
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)};
 require(inet_pton(AF_INET,ip,&a.sin_addr)==1,"IPv4");return a;
}
int main(int argc,char **argv){
 int server=argc==4&&!strcmp(argv[1],"server");
 require(server||(argc==5&&!strcmp(argv[1],"client")),"arguments");
 char *end;unsigned long port=strtoul(argv[argc-1],&end,10);
 require(!*end&&(port==24002||port==24003||port==24009),"port");
 int fd=socket(AF_INET,SOCK_DGRAM,0);require(fd>=0,"socket");
 struct timeval timeout={.tv_sec=8};
 require(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0,"timeout");
 struct sockaddr_in local=addr(argv[2],server?(unsigned)port:0);
 require(bind(fd,(struct sockaddr*)&local,sizeof(local))==0,"bind");
 if(server){puts("READY");fflush(stdout);}
 else {struct sockaddr_in remote=addr(argv[3],(unsigned)port);
 require(connect(fd,(struct sockaddr*)&remote,sizeof(remote))==0,"connect");}
 for(uint32_t i=0;i<4;i++){
  uint32_t payload[3]={htonl(0x4f52414e),htonl((uint32_t)port),htonl(i)},rx[3]={0};
  if(server){struct sockaddr_in peer;socklen_t len=sizeof(peer);
   require(recvfrom(fd,rx,sizeof(rx),0,(struct sockaddr*)&peer,&len)==sizeof(rx),"server recv");
   require(!memcmp(rx,payload,sizeof(rx)),"payload");
   require(sendto(fd,rx,sizeof(rx),0,(struct sockaddr*)&peer,len)==sizeof(rx),"server send");
  }else{
   require(send(fd,payload,sizeof(payload),0)==sizeof(payload),"send");
   require(recv(fd,rx,sizeof(rx),0)==sizeof(rx),"recv");
   require(!memcmp(rx,payload,sizeof(rx)),"echo payload");
  }
 }
 puts(server?"SERVER_PASS 4":"CLIENT_PASS 4");close(fd);return 0;
}

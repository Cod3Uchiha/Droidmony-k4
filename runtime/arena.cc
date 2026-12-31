// The shared memory and the one helper process ("msh -d ROOT"), which plays the part of the kernel that notices when a process ends.
#include "arena.h"
Ids ids; static bool have; bool ns_save(u32); void ns_load(u32);
static int apath(char*b){ const char*x="/../run/arena"; memcpy(b,root,rootlen); memcpy(b+rootlen,x,14); return 0; }
int arena_fd_(){ char b[300]; apath(b); return (int)sc(N_openat,-100,(u64)b,2|02000000); }
bool arena_have(){ return have; }
static bool map(int fd){ i64 r=map_fixed_noreplace(ARENA,ARENA_SIZE,3,1,fd,0); return r==(i64)ARENA; }
void arena_attach(){ int fd=arena_fd_(); if(fd<0)return; have=map(fd)&&__atomic_load_n(&A->magic,__ATOMIC_ACQUIRE); sc(N_close,fd); if(!have)return; u32 pid=(u32)sc(N_getpid); Exec&e=A->exec[pid&4095]; if(e.pid==pid){ ids=e.ids; if(e.ns)ns_load(pid); e.pid=0; } else memcpy(ids.ctx,"u:r:init:s0",12); task_note(); }
bool arena_look(){ int fd=arena_fd_(); return fd>=0&&map(fd)&&__atomic_load_n(&A->magic,__ATOMIC_ACQUIRE); }   // from outside, without becoming a part of it
u32 mypid(){ static u32*pg; if(!pg){ i64 m=sc(N_mmap,0,4096,3,0x22,-1,0); sc(233,m,4096,18); pg=(u32*)m; } if(!*pg)*pg=(u32)sc(N_getpid); return *pg; }  // the page is wiped in a forked child
void task_note(){ if(!have)return; u32 p=mypid(); Task&t=A->task[p&8191]; t.uid=ids.e; t.gid=ids.ge; memcpy(t.ctx,ids.ctx,96); __atomic_store_n(&t.pid,p,__ATOMIC_RELEASE); }
Task*task_find(u32 pid){ if(!have)return 0; for(int i=0;i<8&&pid;i++){ Task&t=A->task[pid&8191]; if(t.pid==pid)return &t;
    char b[300],*w=b; const char*a="/proc/"; while(*a)*w++=*a++; char n[12]; int k=0; for(u32 v=pid;v;v/=10)n[k++]='0'+v%10; while(k)*w++=n[--k]; memcpy(w,"/stat",6); i64 f=sc(N_openat,-100,(u64)b,02000000); if(f<0)return 0; i64 r=sc(N_read,f,(u64)b,299); sc(N_close,f); if(r<=0)return 0; b[r]=0; char*q=b+r; while(q>b&&*q!=')')q--; pid=0; q+=4; while(*q>='0'&&*q<='9')pid=pid*10+*q++-'0'; } return 0; }  // a child that never said anything is what its parent is
void arena_exec(){ if(!have)return; u32 pid=(u32)sc(N_getpid); Exec&e=A->exec[pid&4095]; e.ids=ids; e.ns=ns_save(pid); e.pid=pid; }
// Linux 4.14 predates pidfd_open (434). Keep the process start time so a
// recycled PID is never mistaken for the process we were asked to watch.
struct PollWatch{ u32 pid; u64 start; }; static PollWatch poll_watch[1024]; static u32 poll_count;
static int proc_state(u32 pid,u64*start){
  char path[40]="/proc/",num[12]; int k=0; for(u32 v=pid;v;v/=10)num[k++]='0'+v%10;
  char*w=path+6; while(k)*w++=num[--k]; memcpy(w,"/stat",6);
  i64 fd=sc(N_openat,-100,(u64)path,02000000); if(fd==-2)return -1; if(fd<0)return 0;
  char b[768]; i64 n=sc(N_read,fd,(u64)b,sizeof(b)-1); sc(N_close,fd); if(n<=0)return 0; b[n]=0;
  char*q=b+n; while(q>b&&q[-1]!=')')q--; if(q<=b||q[-1]!=')')return 0;
  while(*q==' ')q++; if(!*q)return 0; char state=*q++; if(state=='Z'||state=='X')return -1;
  // The first token after state is field 4; starttime is field 22.
  for(int field=4;field<=22;field++){
    while(*q==' ')q++; if(!*q)return 0; u64 v=0; bool any=false;
    while(*q>='0'&&*q<='9'){ any=true; v=v*10+(*q++-'0'); }
    if(field==22){ if(!any)return 0; *start=v; return 1; }
    while(*q&&*q!=' ')q++;
  }
  return 0;
}
static void poll_processes(){
  for(u32 i=0;i<poll_count;){
    u64 start=0; int state=proc_state(poll_watch[i].pid,&start);
    if(state<0||(state>0&&start!=poll_watch[i].start)){ binder_died(poll_watch[i].pid); poll_watch[i]=poll_watch[--poll_count]; continue; }
    i++;
  }
}
struct WatchReq{ u32 pid,pad; u64 start; };
struct Sun3{ u16 fam; char p[40]; }; static int wname(Sun3&s,u64 magic){ s.fam=1; char*w=s.p; *w++=0; const char*a="msh-watch-"; while(*a)*w++=*a++; for(int i=0;i<16;i++)*w++="0123456789abcdef"[magic>>(60-4*i)&15]; return w-(char*)&s; }
void watch_me(u32 pid){ Sun3 s; int n=wname(s,A->magic); WatchReq req={pid,0,0}; int state=proc_state(pid,&req.start); if(state<0)return; if(state==0)req.start=0; i64 f=sc(198,1,2|02000000,0); if(f<0)return; i64 r=sc(206,f,(u64)&req,sizeof(req),0,(u64)&s,n); if(r!=(i64)sizeof(req))say("msh: nobody watches process %d (error %d); is `msh -d` running?\n",(u64)pid,r); sc(N_close,f); }
void daemon_main(){ char b[300]; apath(b); b[rootlen+7]=0; sc(N_mkdirat,-100,(u64)b,0700); apath(b); sc(N_unlinkat,-100,(u64)b,0); i64 fd=sc(N_openat,-100,(u64)b,0102|02000000,0600); if(fd<0||sc(N_ftruncate,fd,ARENA_SIZE)||!map((int)fd))die("msh: cannot make %s",b);
  u64 m=0; sc(278,(u64)&m,8,0); u64 magic=m|1; A->boot_pid=(u32)sc(N_getpid); have=true; Sun3 s; int n=wname(s,magic); i64 f=sc(198,1,2|02000000,0),ep=sc(20,02000000); if(sc(200,f,(u64)&s,n))die("msh: watch socket"); struct Ev{ u32 e,p; u64 d; }; Ev e={1,0,0}; sc(21,ep,1,f,(u64)&e);
  void net_changed(); void uev_tell(); char d[300]; apath(d); d[rootlen+7]=0; i64 in=sc(26,02004000); e.d=1; if(in>=0){ sc(27,in,(u64)d,0x80); sc(21,ep,1,in,(u64)&e); } net_changed(); say("msh: ready\n"); __atomic_store_n(&A->magic,magic,__ATOMIC_RELEASE); // publish magic only after watch socket, inotify, and initial net state are ready
  for(;;){ Ev v[16]; i64 k=sc(22,ep,(u64)v,16,poll_count?1000:-1,0,8); for(i64 i=0;i<k;i++)if(v[i].d==1){ alignas(8) char z[2048]; while(sc(N_read,in,(u64)z,sizeof z)>0){} net_changed(); uev_tell(); } else if(!v[i].d){ u32 pid; WatchReq req{}; if(sc(207,f,(u64)&req,sizeof(req),0,0,0)!=(i64)sizeof(req))continue; pid=req.pid; i64 pf=sc(434,pid,0); if(pf<0){
      u64 start=0; int state=proc_state(pid,&start);
      if(state<0||(req.start&&state>0&&start!=req.start)){ binder_died(pid); continue; }
      if(state>0){
        bool found=false; for(u32 z=0;z<poll_count;z++)if(poll_watch[z].pid==pid){ found=true; break; }
        if(!found&&poll_count<1024)poll_watch[poll_count++]={pid,req.start?req.start:start};
        else if(!found)say("msh: pidfd fallback table full; pid %d is not watched\n",(u64)pid);
      } else binder_died(pid);
      continue;
    }
    if(req.start){ u64 start=0; int state=proc_state(pid,&start); if(state<0||(state>0&&start!=req.start)){ sc(N_close,pf); binder_died(pid); continue; } }
    Ev w={1,0,(u64)pid<<32|(u64)pf}; sc(21,ep,1,pf,(u64)&w); } else { u32 pid=v[i].d>>32; int pf=(int)v[i].d; sc(21,ep,2,pf,0); sc(N_close,pf); binder_died(pid); } poll_processes(); } }

// sysmon.cpp
// A tiny, human-friendly system monitor for Linux, written in C++17.
// It reads from /proc and prints a sorted process list with CPU/memory usage.
// Build: g++ -O2 -std=c++17 sysmon.cpp -o sysmon

#include <bits/stdc++.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <signal.h>
#include <fcntl.h>
#include <termios.h>
#include <sys/select.h>
#include <pwd.h>       // for getpwuid(): convert numeric UIDs to user names


using namespace std;

struct ProcSample {
    unsigned long utime=0, stime=0;
    unsigned long long total_time() const { return (unsigned long long)utime + stime; }
};

struct ProcInfo {
    int pid;
    uid_t uid;
    string user;
    string cmd;
    unsigned long vsize=0; // virtual size in bytes
    long rss=0; // resident set size in pages
    double cpu=0.0;
    double mem=0.0;
};

static struct termios orig_termios;

void restore_terminal(){
    tcsetattr(STDIN_FILENO, TCSANOW, &orig_termios);
}

void set_nonblock_terminal(){
    tcgetattr(STDIN_FILENO, &orig_termios);
    atexit(restore_terminal);
    struct termios t = orig_termios;
    // Put the terminal into non-canonical mode and turn off echo.
    // This lets us read single keystrokes without waiting for Enter.
    t.c_lflag &= ~(ICANON | ECHO);
    t.c_cc[VMIN] = 0;
    t.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
}

bool kbhit_char(char &c){
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(STDIN_FILENO, &rfds);
    struct timeval tv = {0, 0};
    int rv = select(STDIN_FILENO+1, &rfds, NULL, NULL, &tv);
    if(rv>0 && FD_ISSET(STDIN_FILENO, &rfds)){
        if(read(STDIN_FILENO, &c, 1) == 1) return true;
    }
    return false;
}

unsigned long long read_total_cpu_time(){
    // Read the aggregated "cpu" line from /proc/stat and return the sum
    // of all columns (user + nice + system + idle + iowait + irq + softirq ...).
    // The returned value is the total number of jiffies since boot.
    FILE *f = fopen("/proc/stat","r");
    if(!f) return 0;
    char buf[4096];
    unsigned long long total = 0;
    if(fgets(buf, sizeof(buf), f)){
        // line starts with "cpu "
        string s(buf);
        istringstream iss(s);
        string tag;
        iss >> tag; // cpu
        unsigned long long x;
        while(iss >> x) total += x;
    }
    fclose(f);
    return total;
}

unsigned long long get_mem_total_kb(){
    FILE *f = fopen("/proc/meminfo","r");
    if(!f) return 1;
    char key[256];
    unsigned long long val=0;
    while(fgets(key, sizeof(key), f)){
        // look for the "MemTotal:" line and parse the kilobyte value
        if(strncmp(key, "MemTotal:", 9)==0){
            sscanf(key+9, "%llu", &val);
            break;
        }
    }
    fclose(f);
    return val; // in KB
}

bool is_number(const string &s){
    for(char c: s) if(!isdigit(c)) return false;
    return !s.empty();
}

string uid_to_user(uid_t uid){
    struct passwd *pw = getpwuid(uid);
    if(pw) return string(pw->pw_name);
    return to_string(uid);
}

bool read_proc_stat(int pid, unsigned long &utime, unsigned long &stime, unsigned long &vsize, long &rss, uid_t &uid, string &cmd){
    // Read process info from /proc/[pid]/stat, /proc/[pid]/status and
    // /proc/[pid]/cmdline and fill the provided output parameters.
    string base = "/proc/" + to_string(pid) + "/";
    string statf = base + "stat";
    string statusf = base + "status";
    string cmdf = base + "cmdline";

    FILE *f = fopen(statf.c_str(), "r");
    if(!f) return false;
    // /proc/[pid]/stat is a single line with many fields like:
    // pid (comm) state ppid ... utime stime cutime cstime ...
    // Note: comm (the program name) is enclosed in parentheses and may contain spaces,
    // so we locate the closing ')' to separate it reliably from the rest of the fields.
    char buf[4096];
    if(!fgets(buf, sizeof(buf), f)){ fclose(f); return false; }
    fclose(f);
    string s(buf);
    // locate the closing ')' that ends the comm field
    size_t rparen = s.rfind(')');
    if(rparen == string::npos) return false;
    string after = s.substr(rparen+2); // skip ") "
    istringstream iss(after);
    // The utime and stime values are at fixed positions in the stat line
    // (utime is the 14th field, stime the 15th counting from 1). To make parsing
    // straightforward we tokenize the entire line (keeping the comm handled above).
    vector<string> toks;
    {
        // also parse the comm (between '(' and ')') as cmd (but cmdline is better)
        string comm = s.substr(s.find('(')+1, rparen - s.find('(') -1);
        // now split whole line by spaces but keep comm removed: we placed after tokens that start from field 3.
    }
    istringstream iss2(s.substr(0, rparen+1) + " " + after);
    string token;
    while(iss2 >> token) toks.push_back(token);
    // Ensure we have enough tokens. utime is at index 13 (0-based), stime at 14.
    if(toks.size() < 15) return false;
    // utime = toks[13], stime = toks[14]
    utime = strtoul(toks[13].c_str(), nullptr, 10);
    stime = strtoul(toks[14].c_str(), nullptr, 10);

    // vsize (virtual memory size) and rss (resident set size) are later fields:
    // vsize at index 22 (0-based) and rss at 23. Parse them if present.
    if(toks.size() > 23){
        vsize = strtoul(toks[22].c_str(), nullptr, 10);
        rss = strtol(toks[23].c_str(), nullptr, 10);
    } else {
        vsize = 0;
        rss = 0;
    }

    // Read /proc/[pid]/status to extract the numeric Uid (process owner).
    f = fopen(statusf.c_str(), "r");
    if(f){
        while(fgets(buf, sizeof(buf), f)){
            if(strncmp(buf, "Uid:", 4)==0){
                uid = (uid_t)atoi(buf+4);
            } else if(strncmp(buf, "Name:",5)==0){
                // could parse name
            }
        }
        fclose(f);
    } else {
        uid = 0;
    }

    // Try to read /proc/[pid]/cmdline which contains the argv strings separated by NULs.
    // If it's empty (kernel threads, etc), fall back to the comm value parsed earlier.
    f = fopen(cmdf.c_str(), "r");
    if(f){
        string c;
        int r = fread(buf,1,sizeof(buf)-1,f);
        fclose(f);
        if(r>0){
            buf[r]=0;
            c = string(buf);
            for(char &ch: c) if(ch==0) ch=' ';
            cmd = c;
        } else {
            // empty cmdline -> maybe kernel thread, fallback to comm
            cmd = toks.size() > 1 ? toks[1] : string();
        }
    } else {
        cmd = toks.size() > 1 ? toks[1] : string();
    }

    return true;
}

int main(){
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    set_nonblock_terminal();

    const long page_size = sysconf(_SC_PAGESIZE); // page size in bytes
    const long clk_ticks = sysconf(_SC_CLK_TCK); // clock ticks (jiffies) per second
    unsigned long long prev_total_cpu = read_total_cpu_time();
    unordered_map<int, ProcSample> prev_proc;

    int refresh_ms = 2000; // 2000 ms default
    bool sort_by_cpu = true;

    while(true){
        unsigned long long total_cpu = read_total_cpu_time();
        unsigned long long delta_total = total_cpu - prev_total_cpu;
        prev_total_cpu = total_cpu;

    // read total system memory (from /proc/meminfo)
        unsigned long long mem_total_kb = get_mem_total_kb();

        vector<ProcInfo> procs;

    // iterate /proc and collect numeric entries (each numeric directory is a PID)
        DIR *d = opendir("/proc");
        if(!d){
            perror("opendir /proc");
            return 1;
        }
        struct dirent *entry;
        while((entry = readdir(d)) != nullptr){
            if(entry->d_type != DT_DIR) continue;
            string name(entry->d_name);
            if(!is_number(name)) continue;
            int pid = stoi(name);
            unsigned long ut=0, st=0, v=0; long rss = 0; uid_t uid=0; string cmd;
            if(!read_proc_stat(pid, ut, st, v, rss, uid, cmd)) continue;
            ProcInfo pi;
            pi.pid = pid;
            pi.uid = uid;
            pi.user = uid_to_user(uid);
            pi.cmd = cmd.empty() ? string("[unknown]") : cmd;
            pi.vsize = v;
            pi.rss = rss;

            // Calculate CPU usage percentage for this process since the last sample
            unsigned long long prev_proc_time = 0;
            auto it = prev_proc.find(pid);
            if(it != prev_proc.end()) prev_proc_time = it->second.total_time();
            unsigned long long cur_proc_time = (unsigned long long)ut + st;
            // how many jiffies the process used since the previous sample
            long double delta_proc = 0;
            if(cur_proc_time >= prev_proc_time) delta_proc = (long double)(cur_proc_time - prev_proc_time);
            long double cpu_percent = 0.0;
            if(delta_total > 0){
                // total_cpu is in USER_HZ units (jiffies) same as /proc stat fields,
                cpu_percent = (delta_proc / (long double)delta_total) * 100.0L;
            }
            pi.cpu = (double)cpu_percent;

            // Compute memory usage percentage of total RAM
            unsigned long long rss_bytes = (unsigned long long)rss * page_size;
            // mem_total_kb -> convert to bytes
            long double mem_percent = 0.0;
            if(mem_total_kb > 0){
                mem_percent = ((long double)rss_bytes / (long double)(mem_total_kb * 1024ULL)) * 100.0L;
            }
            pi.mem = (double)mem_percent;

            // Save this sample so we can compute deltas on the next iteration
            prev_proc[pid] = ProcSample{ut, st};

            procs.push_back(pi);
        }
        closedir(d);

    // Sort the process list by the selected metric (CPU or memory)
        if(sort_by_cpu){
            sort(procs.begin(), procs.end(), [](const ProcInfo &a, const ProcInfo &b){
                if(a.cpu != b.cpu) return a.cpu > b.cpu;
                return a.mem > b.mem;
            });
        } else {
            sort(procs.begin(), procs.end(), [](const ProcInfo &a, const ProcInfo &b){
                if(a.mem != b.mem) return a.mem > b.mem;
                return a.cpu > b.cpu;
            });
        }

    // Refresh the terminal display: clear screen and move cursor home
    cout << "\033[2J\033[H"; // clear + move home
        cout << "SimpleSysMon - refresh " << (refresh_ms/1000.0) << "s  |  sort: " << (sort_by_cpu? "CPU":"MEM")
             << "  |  q=quit  c=sortCPU  m=sortMEM  k=kill  +/- change interval\n";
        cout << left << setw(6) << "PID" << setw(10) << "USER" << setw(8) << "%CPU" << setw(8) << "%MEM"
             << setw(12) << "VSZ" << setw(10) << "RSS" << "COMMAND\n";
        cout << string(80, '-') << "\n";

        int show = min((size_t)50, procs.size());
        for(int i=0;i<show;i++){
            auto &p = procs[i];
            cout << setw(6) << p.pid << setw(10) << p.user
                 << setw(8) << fixed << setprecision(1) << p.cpu
                 << setw(8) << fixed << setprecision(1) << p.mem
                 << setw(12) << (p.vsize/1024)  // display VSZ in KB
                 << setw(10) << (p.rss * page_size / 1024)
                 << p.cmd.substr(0, 60)
                 << "\n";
        }
        cout << flush;

        // Wait in small intervals while checking for keystrokes without blocking
        int slept = 0;
        int step_ms = 100; // check every 100ms for input
        bool should_quit = false;
        while(slept < refresh_ms){
            char c;
            if(kbhit_char(c)){
                if(c == 'q'){ should_quit = true; break; }
                else if(c == 'c'){ sort_by_cpu = true; }
                else if(c == 'm'){ sort_by_cpu = false; }
                else if(c == '+'){ refresh_ms = max(200, refresh_ms - 200); } // faster
                else if(c == '-'){ refresh_ms = min(10000, refresh_ms + 200); } // slower
                else if(c == 'k'){
                    // Prompt the user for a PID to kill. Temporarily restore
                    // the terminal to canonical mode so getline() works as usual.
                    restore_terminal(); // enable normal input for prompt
                    cout << "\nEnter PID to kill: " << flush;
                    string pidstr;
                    if(!getline(cin, pidstr)) pidstr.clear();
                    set_nonblock_terminal();
                    if(is_number(pidstr)){
                        int kp = stoi(pidstr);
                        if(kill(kp, SIGTERM) == 0) cout << "\nSent SIGTERM to " << kp << "\n";
                        else perror("kill");
                    } else {
                        cout << "\nInvalid PID\n";
                    }
                }
            }
            if(should_quit) break;
            usleep(step_ms * 1000);
            slept += step_ms;
        }
        if(should_quit) break;
    }

    // restore terminal mode on exit
    restore_terminal();
    cout << "\nExiting SimpleSysMon\n";
    return 0;
}


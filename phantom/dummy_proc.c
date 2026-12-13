#include stdio.h
#include unistd.h

int main(void)
{
    printf(Dummy process running. PID = %dn, getpid());
    fflush(stdout);

    while (1) {
        sleep(10);
    }

    return 0;
}
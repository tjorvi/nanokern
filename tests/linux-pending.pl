use strict;
use warnings;
use Fcntl qw(F_SETFD F_SETFL O_NONBLOCK);
use Socket;
alarm 15;
pipe(my $logs, my $trace) or die $!;
pipe(my $console, my $output) or die $!;
socketpair(my $host, my $runner, AF_UNIX, SOCK_DGRAM, 0) or die $!;
# Hold the worker in its trace write, before it posts the write completion.
# Request 1 is the app's start, which the service does not trace.
fcntl($trace, F_SETFL, O_NONBLOCK) or die $!;
my $filled = 0;
for my $size (4096, 1) {
    while (defined(my $n = syswrite($trace, 'x' x $size))) { $filled += $n; }
    die $! unless $!{EAGAIN};
}
fcntl($trace, F_SETFL, 0) or die $!;
my $child = fork();
defined $child or die $!;
if ($child == 0) {
    alarm 15;
    close $host;
    fcntl($runner, F_SETFD, 0) or die $!;
    $ENV{NANO_MESSAGE_FD} = fileno $runner;
    open STDOUT, '>&', $output or die $!;
    open STDERR, '>&', $trace or die $!;
    exec @ARGV or die $!;
}
close $trace;
close $output;
close $runner;
die "boot" unless <$console> eq "hello from nano\n";
die "linux write" unless <$console> eq "hello\n";
send($host, pack("Q<a*", 1, "running"), 0) or die $!;
die "blocked scheduler" unless <$console> eq "parent ran during syscall\n";
while ($filled) {
    my $n = sysread($logs, my $bytes, $filled);
    die "lost trace" unless $n;
    $filled -= $n;
}
my $write = <$logs>;
my $exit = <$logs>;
die "write trace: $write" unless $write =~ /pid=2 tid=2 req=2 write\[64\].* -> 6/;
die "exit trace: $exit" unless $exit =~ /pid=2 tid=2 req=3 exit\[93\]\(42,/;
die "guest shutdown" unless <$console> eq "back in kernel\n";
waitpid($child, 0);
die "guest failed: $?" if $?;

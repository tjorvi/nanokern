use strict;
use warnings;
use Socket;
use Fcntl qw(F_SETFD);
alarm 10;
socketpair(my $host, my $runner, AF_UNIX, SOCK_DGRAM, 0) or die "socketpair: $!";
my $child = fork();
defined $child or die "fork: $!";
if ($child == 0) {
    alarm 10;
    close $host;
    fcntl($runner, F_SETFD, 0) or die "inherit socket: $!";
    $ENV{NANO_MESSAGE_FD} = fileno $runner;
    exec @ARGV or die "exec: $!";
}
close $runner;

sub message {
    my $packet;
    defined recv($host, $packet, 264, 0) or die "recv: $!";
    length($packet) >= 8 or die "missing sender";
    return unpack("Q<a*", $packet);
}
sub deliver {
    my ($id, $bytes) = @_;
    defined send($host, pack("Q<a*", $id, $bytes), 0) or die "send: $!";
}

my %id;
for (1..2) {
    my ($sender, $tag) = message();
    $id{$tag} = $sender;
}
die "wrong senders" unless $id{root} == 1 && $id{peer} > 1;
deliver(99999, "unknown pid");
deliver($id{root}, chr($_)) for 0..11;
my ($sender, $tag) = message();
die "wrong acknowledgement" unless $sender == $id{root} && $tag eq "drained";
deliver($id{peer}, "second");
waitpid($child, 0);
die "guest failed: $?" if $?;

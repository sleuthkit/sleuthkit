#!/usr/bin/perl -w
#
# Regression test for issue #2712: with -y the timeline is printed in UTC, so
# the DATE range has to be read as UTC as well.  Before the fix both range
# boundaries were shifted by the offset of the local time zone, which dropped
# entries at the beginning of the range and added entries before it.
#
# The test needs a platform where $ENV{TZ} is honoured; otherwise it is
# skipped, because it could not tell a correct filter from a broken one.

use strict;
use File::Temp qw(tempdir);
use File::Spec;
use Test::More;

my $mactime = File::Spec->catfile( File::Spec->curdir, 'mactime' );
skip_test('mactime was not built (run make first)') unless -x $mactime;

#  A non-zero offset is required for the test to have any power at all.
local $ENV{TZ} = 'EST5EDT';
my $west_hour = ( localtime(0) )[2];    #  1970-01-01T00:00:00Z is 19:00 EST
$ENV{TZ} = 'XXX-8';
my $east_hour = ( localtime(0) )[2];    #  and 08:00 at UTC+8
$ENV{TZ} = 'EST5EDT';
skip_test('$ENV{TZ} is not honored on this platform')
  unless 19 == $west_hour && 8 == $east_hour;

my @entries = (
    [ '/before', 1534957200 ],          #  2018-08-22T17:00:00Z
    [ '/first',  1534984833 ],          #  2018-08-23T00:40:33Z, see #2712
    [ '/inside', 1535198400 ],          #  2018-08-25T12:00:00Z
    [ '/near',   1536274800 ],          #  2018-09-06T23:00:00Z
    [ '/after',  1536310800 ],          #  2018-09-07T05:00:00Z
    [ '/y1990',  645451200 ],           #  1990-06-15T12:00:00Z
);

my $dir  = tempdir( CLEANUP => 1 );
my $body = File::Spec->catfile( $dir, 'body.txt' );
open my $fh, '>', $body or die "cannot write $body: $!\n";
my $inode = 100;
for my $entry (@entries) {
    my ( $name, $time ) = @$entry;
    printf $fh "0|%s|%d|r/rrwxrwxrwx|0|0|0|%d|%d|%d|%d\n", $name,
      $inode++, $time, $time, $time, $time;
}
close $fh or die "cannot write $body: $!\n";

my @range = ( '-y', '-d', '-b', $body, '2018-08-23..2018-09-07' );

#  '/first' is 2018-08-22 in a zone west of UTC but 2018-08-23 in UTC, and it
#  is inside the range because the range is a UTC range.
my $utc = run(@range);
like( $utc, qr{^2018-08-23T00:40:33Z.*"/first"}m, 'first entry of the range' );
like( $utc, qr{^2018-08-25T12:00:00Z.*"/inside"}m,  'entry inside the range' );
unlike( $utc, qr{/before}, 'entry before the range is dropped' );
unlike( $utc, qr{/after},  'entry after the range is dropped' );

#  East of UTC a local filter added '/before', so the result must not depend
#  on the local time zone at all.
$ENV{TZ} = 'XXX-8';
my $east = run(@range);
unlike( $east, qr{/before}, 'range does not widen east of UTC' );
is( $east, $utc, 'range is independent of the local time zone' );

#  -z describes the time zone of the body file only, it must not change how
#  the range is read with -y.
is( run( '-y', '-z', 'UTC', '-d', '-b', $body, '2018-08-23..2018-09-07' ),
    $utc, '-z does not change the -y range' );

#  The temporary zone is only for the range parse; the header still reports
#  the zone the caller is in.
$ENV{TZ} = 'EST5EDT';
my $header = run( '-y', '-h', '-d', '-b', $body, '2018-08-23..2018-09-07' );
like( $header, qr{Timezone: EST5EDT}, 'header keeps the caller zone' );
unlike( $header, qr{UTC0}, 'UTC0 does not leak into the output' );

#  Without -y the timeline is printed in local time and the range is still
#  read in local time, so only the -y path changes.
$ENV{TZ} = 'EST5EDT';
my $local = run( '-d', '-b', $body, '2018-08-23..2018-09-07' );
like( $local, qr{/inside}, 'local timeline still prints entries' );
unlike( $local, qr{/first}, 'local range still uses local time' );

#  -z still selects the zone of a local timeline, so the very same range does
#  contain '/first' there.
like( run( '-z', 'UTC', '-d', '-b', $body, '2018-08-23..2018-09-07' ),
    qr{/first}, '-z still selects the zone without -y' );

#  A 1990 date must not be moved by a century (some time libraries window a
#  two digit year offset).
like( run( '-y', '-d', '-b', $body, '1990-06-01..1990-07-01' ),
    qr{^1990-06-15T12:00:00Z.*"/y1990"}m, '1990 is not windowed' );

#  Dates that mktime() cannot represent are still rejected, and the range is
#  invalid as a whole.
like( run( '-y', '-d', '-b', $body, '0070-01-01..0070-01-02' ),
    qr{Invalid Date: 0070-01-01}, 'pre-1970 range is rejected' );
like( run( '-y', '-d', '-b', $body, '2018-08-01..nonsense' ),
    qr{Invalid Date: nonsense}, 'malformed upper bound is rejected' );

done_testing();

#  Exit with 77 so that automake's test driver reports the test as skipped.
sub skip_test {
    my ($why) = @_;
    print "1..0 # SKIP $why\n";
    exit 77;
}

#  Run the built mactime script and return stdout and stderr.
sub run {
    my @args = @_;
    my $pid  = open my $pipe, '-|';
    die "cannot fork: $!\n" unless defined $pid;
    if ( !$pid ) {
        open STDERR, '>&', \*STDOUT or die "cannot redirect stderr: $!\n";
        exec $^X, $mactime, @args or die "cannot run $mactime: $!\n";
    }
    local $/;
    my $out = <$pipe>;
    close $pipe;
    return defined $out ? $out : '';
}

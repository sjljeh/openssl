#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT);
use OpenSSL::Test::Utils;

setup("test_pqc_hybrid_slhdsa_sntrup761");

plan skip_all => 'SLH-DSA is not supported in this build' if disabled('slh-dsa');
plan skip_all => 'EC/ECX is not supported in this build' if disabled('ec') || disabled('ecx');

plan tests => 1;

ok(run(test(["pqc_hybrid_slhdsa_sntrup761_test"])),
   "running pqc_hybrid_slhdsa_sntrup761_test");

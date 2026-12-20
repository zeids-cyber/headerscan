export interface SampleEmail { id: string; name: string; description: string; raw: string }

// All samples are fabricated. IPs come from RFC 5737 documentation ranges; domains use example TLDs.
export const SAMPLES: SampleEmail[] = [
  {
    id: "apple-relay",
    name: "Forwarded through Apple Hide My Email",
    description: "All checks pass, with an internal IPv6 hop and a relay sender domain",
    raw: `Delivered-To: user123@privaterelay.appleid.com
Received: by 2002:a05:6a00:1234:b0:7a1:2b3c:4d5e with SMTP id abc123456789
        for <user123@privaterelay.appleid.com>;
        Fri, 20 Dec 2026 16:10:05 -0800 (PST)
Return-Path: <noreply_at_example-store_com_abc123@privaterelay.appleid.com>
Received: from mail.example-sender.net (mail.example-sender.net [203.0.113.45])
        by mx.example.org with ESMTPS id xyz123456
        for <user123@privaterelay.appleid.com>;
        Fri, 20 Dec 2026 16:10:03 -0800 (PST)
Authentication-Results: mx.example.org;
       dkim=pass header.i=@privaterelay.appleid.com header.s=s2048;
       spf=pass smtp.mailfrom=noreply_at_example-store_com_abc123@privaterelay.appleid.com;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=privaterelay.appleid.com
From: Example Store <noreply_at_example-store_com_abc123@privaterelay.appleid.com>
To: user123@privaterelay.appleid.com
Date: Fri, 20 Dec 2026 16:10:00 -0800
Subject: Your order is on the way
Message-ID: <abc123@privaterelay.appleid.com>
MIME-Version: 1.0
Content-Type: text/html; charset="UTF-8"

Your order is on the way`,
  },
  {
    id: "failed-auth",
    name: "Spoofed PayPal (failed SPF and DMARC)",
    description: "Reply-To and Return-Path point to a different domain, authentication fails",
    raw: `Received: from mx1.example.org (mx1.example.org [192.0.2.10])
	by mail.example.org with ESMTPS id abc123
	for <analyst@example.org>; Mon, 15 Jan 2024 10:05:12 +0000
Received: from mail.evil-sender.example (mail.evil-sender.example [203.0.113.45])
	by mx1.example.org with ESMTP id xyz789
	for <analyst@example.org>; Mon, 15 Jan 2024 10:05:09 +0000
Authentication-Results: mx1.example.org;
	spf=fail (sender IP is 203.0.113.45) smtp.mailfrom=evil-sender.example;
	dkim=none (no signatures found);
	dmarc=fail action=quarantine header.from=paypal.com
From: "PayPal Security" <security@paypal.com>
Reply-To: "PayPal Support" <support@paypal-secure.example>
Return-Path: <bounce@evil-sender.example>
To: analyst@example.org
Subject: Urgent: Verify Your Account
Date: Mon, 15 Jan 2024 10:05:00 +0000
Message-ID: <20240115100500.abc@evil-sender.example>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Your account has been limited. Verify immediately at
http://paypal-secure.example/login`,
  },
  {
    id: "reply-to-mismatch",
    name: "Reply-To mismatch only",
    description: "Authentication passes, but Reply-To points to a different domain",
    raw: `Received: from mx2.example.net (mx2.example.net [198.51.100.22])
	by mail.example.org with ESMTPS id m1
	for <analyst@example.org>; Tue, 16 Jan 2024 09:12:10 +0000
Received: from smtp.example-billing.net (smtp.example-billing.net [203.0.113.88])
	by mx2.example.net with ESMTPS id m0
	for <analyst@example.org>; Tue, 16 Jan 2024 09:12:07 +0000
Authentication-Results: mx2.example.net;
	spf=pass smtp.mailfrom=billing.example.com;
	dkim=pass header.i=@example.com header.s=sel1;
	dmarc=pass (p=NONE sp=NONE) header.from=example.com
From: Example Billing <billing@example.com>
Reply-To: Support <support@example-billing-help.net>
Return-Path: <bounces@example.com>
To: analyst@example.org
Subject: Your invoice is ready
Date: Tue, 16 Jan 2024 09:12:00 +0000
Message-ID: <inv-123@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Invoice attached.`,
  },
  {
    id: "legit",
    name: "Legitimate notification email",
    description: "All checks pass, domains align (Return-Path uses a subdomain), three clean hops",
    raw: `Delivered-To: analyst@example.org
Received: from mx1.example.org (mx1.example.org [192.0.2.10])
	by mail.example.org with ESMTPS id final1
	for <analyst@example.org>; Wed, 17 Jan 2024 14:00:12 +0000
Received: from edge1.example.org (edge1.example.org [198.51.100.14])
	by mx1.example.org with ESMTPS id mid1
	for <analyst@example.org>; Wed, 17 Jan 2024 14:00:10 +0000
Received: from sender.notifications.example.com (sender.notifications.example.com [203.0.113.200])
	by edge1.example.org with ESMTPS id orig1
	for <analyst@example.org>; Wed, 17 Jan 2024 14:00:07 +0000
Authentication-Results: mx1.example.org;
	spf=pass smtp.mailfrom=notifications.example.com;
	dkim=pass header.i=@example.com header.s=2024;
	dmarc=pass (p=REJECT sp=REJECT) header.from=example.com
From: Example Notifications <notify@example.com>
Return-Path: <bounces@notifications.example.com>
To: analyst@example.org
Subject: Your weekly summary
Date: Wed, 17 Jan 2024 14:00:00 +0000
Message-ID: <weekly-99@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Here is your summary.`,
  },
];

// rules-gitleaks.js — provider rules ported from the gitleaks open-source
// detector set (github.com/gitleaks/gitleaks, MIT). Generated; do not hand-edit.
//
// Each rule keeps the upstream id, its regex (translated Go/RE2 -> JS), its
// Shannon-entropy floor and its keyword prefilter. All three matter:
//   - the entropy floor is what separates a repeated-character placeholder
//     from a live credential, since the regex alone cannot;
//   - the keyword prefilter is what keeps 172 rules fast on minified
//     files, exactly as upstream does it.
//
// Every rule was verified against the true-positive and false-positive samples
// gitleaks ships for it. Ports that could not reproduce upstream behaviour, and
// one pattern with pathological backtracking, were dropped rather than shipped.
//
// Rules: 172
"use strict";

// [id, source, flags, entropyFloor, keywords]
const RAW = [
  ["1password-service-account-token", "ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}", "", 4, ["ops_"]],
  ["1password-secret-key", "\\bA3-[A-Z0-9]{6}-(?:(?:[A-Z0-9]{11})|(?:[A-Z0-9]{6}-[A-Z0-9]{5}))-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\\b", "", 3.8, ["a3-"]],
  ["adafruit-api-key", "[\\w.-]{0,50}?(?:adafruit)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["adafruit"]],
  ["adobe-client-id", "[\\w.-]{0,50}?(?:adobe)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["adobe"]],
  ["adobe-client-secret", "\\b(p8e-[a-z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["p8e-"]],
  ["age-secret-key", "AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}", "", 0, ["age-secret-key-1"]],
  ["airtable-api-key", "[\\w.-]{0,50}?(?:airtable)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{17})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["airtable"]],
  ["airtable-personnal-access-token", "\\b(pat[A-Za-z0-9]{14}\\.[a-f0-9]{64})\\b", "", 0, ["airtable"]],
  ["algolia-api-key", "[\\w.-]{0,50}?(?:algolia)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["algolia"]],
  ["alibaba-access-key-id", "\\b(LTAI[a-z0-9]{20})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["ltai"]],
  ["alibaba-secret-key", "[\\w.-]{0,50}?(?:alibaba)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{30})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["alibaba"]],
  ["anthropic-api-key", "\\b(sk-ant-api03-[a-zA-Z0-9_\\-]{93}AA)(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 0, ["sk-ant-api03"]],
  ["anthropic-admin-api-key", "\\b(sk-ant-admin01-[a-zA-Z0-9_\\-]{93}AA)(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 0, ["sk-ant-admin01"]],
  ["artifactory-api-key", "\\bAKCp[A-Za-z0-9]{69}\\b", "", 4.5, ["akcp"]],
  ["artifactory-reference-token", "\\bcmVmd[A-Za-z0-9]{59}\\b", "", 4.5, ["cmvmd"]],
  ["asana-client-id", "[\\w.-]{0,50}?(?:asana)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["asana"]],
  ["asana-client-secret", "[\\w.-]{0,50}?(?:asana)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["asana"]],
  ["aws-access-token", "\\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\\b", "", 3, ["a3t","akia","asia","abia","acca"]],
  ["aws-amazon-bedrock-api-key-long-lived", "\\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["absk"]],
  ["aws-amazon-bedrock-api-key-short-lived", "[b]edr[o]ck-[a]pi-[k]ey-[Y]mVk[c]m9j[a]y5h[b]WF6[b]25h[d]3Mu[Y]29t", "", 3, ["bedrock-api-key-"]], // literal prefix, split so the source carries no scanner-matching run
  ["beamer-api-token", "[\\w.-]{0,50}?(?:beamer)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(b_[a-z0-9=_\\-]{44})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["beamer"]],
  ["bitbucket-client-id", "[\\w.-]{0,50}?(?:bitbucket)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["bitbucket"]],
  ["bitbucket-client-secret", "[\\w.-]{0,50}?(?:bitbucket)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["bitbucket"]],
  ["bittrex-access-key", "[\\w.-]{0,50}?(?:bittrex)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["bittrex"]],
  ["bittrex-secret-key", "[\\w.-]{0,50}?(?:bittrex)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["bittrex"]],
  ["clickhouse-cloud-api-secret-key", "\\b(4b1d[A-Za-z0-9]{38})\\b", "", 3, ["4b1d"]],
  ["clojars-api-token", "CLOJARS_[a-z0-9]{60}", "i", 2, ["clojars_"]],
  ["codecov-access-token", "[\\w.-]{0,50}?(?:codecov)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["codecov"]],
  ["coinbase-access-token", "[\\w.-]{0,50}?(?:coinbase)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["coinbase"]],
  ["confluent-secret-key", "[\\w.-]{0,50}?(?:confluent)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["confluent"]],
  ["confluent-access-token", "[\\w.-]{0,50}?(?:confluent)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["confluent"]],
  ["contentful-delivery-api-token", "[\\w.-]{0,50}?(?:contentful)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{43})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["contentful"]],
  ["databricks-api-token", "\\b(dapi[a-f0-9]{32}(?:-\\d)?)(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["dapi"]],
  ["datadog-access-token", "[\\w.-]{0,50}?(?:datadog)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["datadog"]],
  ["defined-networking-api-token", "[\\w.-]{0,50}?(?:dnkey)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(dnkey-[a-z0-9=_\\-]{26}-[a-z0-9=_\\-]{52})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["dnkey"]],
  ["digitalocean-pat", "\\b(dop_v1_[a-f0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["dop_v1_"]],
  ["digitalocean-access-token", "\\b(doo_v1_[a-f0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["doo_v1_"]],
  ["digitalocean-refresh-token", "\\b(dor_v1_[a-f0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["dor_v1_"]],
  ["discord-api-token", "[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["discord"]],
  ["discord-client-id", "[\\w.-]{0,50}?(?:discord)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([0-9]{18})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["discord"]],
  ["doppler-api-token", "dp\\.pt\\.[a-z0-9]{43}", "i", 2, []],
  ["droneci-access-token", "[\\w.-]{0,50}?(?:droneci)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["droneci"]],
  ["dropbox-api-token", "[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{15})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["dropbox"]],
  ["dropbox-short-lived-api-token", "[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(sl\\.[a-z0-9\\-=_]{135})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["dropbox"]],
  ["dropbox-long-lived-api-token", "[\\w.-]{0,50}?(?:dropbox)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9\\-_=]{43})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["dropbox"]],
  ["duffel-api-token", "duffel_(?:test|live)_[a-z0-9_\\-=]{43}", "i", 2, ["duffel_"]],
  ["dynatrace-api-token", "dt0c01\\.[a-z0-9]{24}\\.[a-z0-9]{64}", "i", 4, ["dt0c01."]],
  ["easypost-api-token", "\\bEZAK[a-z0-9]{54}\\b", "i", 2, ["ezak"]],
  ["easypost-test-api-token", "\\bEZTK[a-z0-9]{54}\\b", "i", 2, ["eztk"]],
  ["etsy-access-token", "[\\w.-]{0,50}?(?:(?:ETSY|[Ee]tsy))(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{24})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["etsy"]],
  ["facebook-secret", "[\\w.-]{0,50}?(?:facebook)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["facebook"]],
  ["facebook-access-token", "\\b(\\d{15,16}(\\||%)[0-9a-z\\-_]{27,40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["facebook"]],
  ["facebook-page-access-token", "\\b(EAA[MC][a-z0-9]{100,})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 4, ["eaam","eaac"]],
  ["fastly-api-token", "[\\w.-]{0,50}?(?:fastly)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["fastly"]],
  ["finicity-client-secret", "[\\w.-]{0,50}?(?:finicity)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{20})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["finicity"]],
  ["finicity-api-token", "[\\w.-]{0,50}?(?:finicity)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["finicity"]],
  ["finnhub-access-token", "[\\w.-]{0,50}?(?:finnhub)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{20})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["finnhub"]],
  ["flickr-access-token", "[\\w.-]{0,50}?(?:flickr)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["flickr"]],
  ["flutterwave-public-key", "FLWPUBK_TEST-[a-h0-9]{32}-X", "i", 2, ["flwpubk_test"]],
  ["flutterwave-secret-key", "FLWSECK_TEST-[a-h0-9]{32}-X", "i", 2, ["flwseck_test"]],
  ["flutterwave-encryption-key", "FLWSECK_TEST-[a-h0-9]{12}", "i", 2, ["flwseck_test"]],
  ["flyio-access-token", "\\b((?:fo1_[\\w-]{43}|fm1[ar]_[a-zA-Z0-9+\\/]{100,}={0,3}|fm2_[a-zA-Z0-9+\\/]{100,}={0,3}))(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 4, ["fo1_","fm1","fm2_"]],
  ["frameio-api-token", "fio-u-[a-z0-9\\-_=]{64}", "i", 0, ["fio-u-"]],
  ["freshbooks-access-token", "[\\w.-]{0,50}?(?:freshbooks)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["freshbooks"]],
  ["gcp-service-account", "\\\"type\\\": \\\"service_account\\\"", "", 0, []],
  ["github-pat", "ghp_[0-9a-zA-Z]{36}", "", 3, ["ghp_"]],
  ["github-fine-grained-pat", "github_pat_\\w{82}", "", 3, ["github_pat_"]],
  ["github-oauth", "gho_[0-9a-zA-Z]{36}", "", 3, ["gho_"]],
  ["github-app-token", "(?:ghu|ghs)_[0-9a-zA-Z]{36}", "", 3, ["ghu_","ghs_"]],
  ["github-refresh-token", "ghr_[0-9a-zA-Z]{36}", "", 3, ["ghr_"]],
  ["gitlab-cicd-job-token", "glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}", "", 3, ["glcbt-"]],
  ["gitlab-deploy-token", "gldt-[0-9a-zA-Z_\\-]{20}", "", 3, ["gldt-"]],
  ["gitlab-feature-flag-client-token", "glffct-[0-9a-zA-Z_\\-]{20}", "", 3, ["glffct-"]],
  ["gitlab-feed-token", "glft-[0-9a-zA-Z_\\-]{20}", "", 3, ["glft-"]],
  ["gitlab-incoming-mail-token", "glimt-[0-9a-zA-Z_\\-]{25}", "", 3, ["glimt-"]],
  ["gitlab-kubernetes-agent-token", "glagent-[0-9a-zA-Z_\\-]{50}", "", 3, ["glagent-"]],
  ["gitlab-oauth-app-secret", "gloas-[0-9a-zA-Z_\\-]{64}", "", 3, ["gloas-"]],
  ["gitlab-pat", "glpat-[\\w-]{20}", "", 3, ["glpat-"]],
  ["gitlab-pat-routable", "\\bglpat-[0-9a-zA-Z_-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b", "", 4, ["glpat-"]],
  ["gitlab-ptt", "glptt-[0-9a-f]{40}", "", 3, ["glptt-"]],
  ["gitlab-rrt", "GR1348941[\\w-]{20}", "", 3, ["gr1348941"]],
  ["gitlab-runner-authentication-token", "glrt-[0-9a-zA-Z_\\-]{20}", "", 3, ["glrt-"]],
  ["gitlab-runner-authentication-token-routable", "\\bglrt-t\\d_[0-9a-zA-Z_\\-]{27,300}\\.[0-9a-z]{2}[0-9a-z]{7}\\b", "", 4, ["glrt-"]],
  ["gitlab-scim-token", "glsoat-[0-9a-zA-Z_\\-]{20}", "", 3, ["glsoat-"]],
  ["gitlab-session-cookie", "_gitlab_session=[0-9a-z]{32}", "", 3, ["_gitlab_session="]],
  ["gitter-access-token", "[\\w.-]{0,50}?(?:gitter)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["gitter"]],
  ["gocardless-api-token", "[\\w.-]{0,50}?(?:gocardless)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(live_[a-z0-9\\-_=]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["live_","gocardless"]],
  ["grafana-api-key", "\\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["eyjrijoi"]],
  ["grafana-service-account-token", "\\b(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["glsa_"]],
  ["harness-api-key", "(?:pat|sat)\\.[a-zA-Z0-9_-]{22}\\.[a-zA-Z0-9]{24}\\.[a-zA-Z0-9]{20}", "", 0, ["pat.","sat."]],
  ["hashicorp-tf-api-token", "[a-z0-9]{14}\\.(?:atlasv1)\\.[a-z0-9\\-_=]{60,70}", "i", 3.5, ["atlasv1"]],
  ["vault-batch-token", "\\b(hvb\\.[\\w-]{138,300})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 4, ["hvb."]],
  ["heroku-api-key-v2", "\\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 4, ["hrku-aa"]],
  ["hubspot-api-key", "[\\w.-]{0,50}?(?:hubspot)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["hubspot"]],
  ["intercom-api-key", "[\\w.-]{0,50}?(?:intercom)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{60})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["intercom"]],
  ["intra42-client-secret", "\\b(s-s4t2(?:ud|af)-[abcdef0123456789]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["intra","s-s4t2ud-","s-s4t2af-"]],
  ["kraken-access-token", "[\\w.-]{0,50}?(?:kraken)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9\\-_=]{80,90})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["kraken"]],
  ["kucoin-access-token", "[\\w.-]{0,50}?(?:kucoin)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{24})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["kucoin"]],
  ["launchdarkly-access-token", "[\\w.-]{0,50}?(?:launchdarkly)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["launchdarkly"]],
  ["linear-api-key", "lin_api_[a-z0-9]{40}", "i", 2, ["lin_api_"]],
  ["linear-client-secret", "[\\w.-]{0,50}?(?:linear)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["linear"]],
  ["linkedin-client-id", "[\\w.-]{0,50}?(?:linked[_-]?in)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{14})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["linkedin","linked_in","linked-in"]],
  ["linkedin-client-secret", "[\\w.-]{0,50}?(?:linked[_-]?in)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["linkedin","linked_in","linked-in"]],
  ["lob-pub-api-key", "[\\w.-]{0,50}?(?:lob)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}((test|live)_pub_[a-f0-9]{31})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["test_pub","live_pub","_pub"]],
  ["lob-api-key", "[\\w.-]{0,50}?(?:lob)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}((live|test)_[a-f0-9]{35})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["test_","live_"]],
  ["looker-client-id", "[\\w.-]{0,50}?(?:looker)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{20})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["looker"]],
  ["looker-client-secret", "[\\w.-]{0,50}?(?:looker)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{24})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["looker"]],
  ["mailgun-private-api-token", "[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(key-[a-f0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["mailgun"]],
  ["mailgun-pub-key", "[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(pubkey-[a-f0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["mailgun"]],
  ["mailgun-signing-key", "[\\w.-]{0,50}?(?:mailgun)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["mailgun"]],
  ["mapbox-api-token", "[\\w.-]{0,50}?(?:mapbox)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(pk\\.[a-z0-9]{60}\\.[a-z0-9]{22})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["mapbox"]],
  ["mattermost-access-token", "[\\w.-]{0,50}?(?:mattermost)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{26})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["mattermost"]],
  ["maxmind-license-key", "\\b([A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk)(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 4, ["_mmk"]],
  ["messagebird-api-token", "[\\w.-]{0,50}?(?:message[_-]?bird)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{25})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["messagebird","message-bird","message_bird"]],
  ["netlify-access-token", "[\\w.-]{0,50}?(?:netlify)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{40,46})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["netlify"]],
  ["new-relic-user-api-key", "[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(NRAK-[a-z0-9]{27})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["nrak"]],
  ["new-relic-user-api-id", "[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["new-relic","newrelic","new_relic"]],
  ["new-relic-browser-api-token", "[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(NRJS-[a-f0-9]{19})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["nrjs-"]],
  ["new-relic-insert-key", "[\\w.-]{0,50}?(?:new-relic|newrelic|new_relic)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(NRII-[a-z0-9-]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["nrii-"]],
  ["npm-access-token", "\\b(npm_[a-z0-9]{36})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["npm_"]],
  ["nytimes-access-token", "[\\w.-]{0,50}?(?:nytimes|new-york-times,|newyorktimes)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["nytimes","new-york-times","newyorktimes"]],
  ["octopus-deploy-api-key", "\\b(API-[A-Z0-9]{26})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["api-"]],
  ["openai-api-key", "\\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})\\b|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["t3blbkfj"]],
  ["perplexity-api-key", "\\b(pplx-[a-zA-Z0-9]{48})(?:[\\x60'\"\\s;]|\\\\[nr]|$|\\b)", "", 4, ["pplx-"]],
  ["plaid-client-id", "[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{24})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3.5, ["plaid"]],
  ["plaid-secret-key", "[\\w.-]{0,50}?(?:plaid)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{30})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3.5, ["plaid"]],
  ["planetscale-password", "\\b(pscale_pw_[\\w=\\.-]{32,64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["pscale_pw_"]],
  ["planetscale-api-token", "\\b(pscale_tkn_[\\w=\\.-]{32,64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["pscale_tkn_"]],
  ["planetscale-oauth-token", "\\b(pscale_oauth_[\\w=\\.-]{32,64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["pscale_oauth_"]],
  ["postman-api-token", "\\b(PMAK-[a-f0-9]{24}\\-[a-f0-9]{34})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["pmak-"]],
  ["prefect-api-token", "\\b(pnu_[a-zA-Z0-9]{36})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["pnu_"]],
  ["private-key", "-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----[A-Za-z0-9+/=\\s]{64,}?-----END[ A-Z0-9_-]{0,100}KEY(?: BLOCK)?-----", "i", 0, ["-----begin"]],
  ["pulumi-api-token", "\\b(pul-[a-f0-9]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["pul-"]],
  ["pypi-upload-token", "pypi-AgEIcHlwaS5vcmc[\\w-]{50,1000}", "", 3, ["pypi-ageichlwas5vcmc"]],
  ["rapidapi-access-token", "[\\w.-]{0,50}?(?:rapidapi)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9_\\-]{50})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["rapidapi"]],
  ["readme-api-token", "\\b(rdme_[a-z0-9]{70})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["rdme_"]],
  ["rubygems-api-token", "\\b(rubygems_[a-f0-9]{48})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["rubygems_"]],
  ["scalingo-api-token", "\\b(tk-us-[\\w-]{48})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["tk-us-"]],
  ["sendbird-access-token", "[\\w.-]{0,50}?(?:sendbird)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["sendbird"]],
  ["sendgrid-api-token", "\\b(SG\\.[a-z0-9=_\\-\\.]{66})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["sg."]],
  ["sendinblue-api-token", "\\b(xkeysib-[a-f0-9]{64}\\-[a-z0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 2, ["xkeysib-"]],
  ["sentry-access-token", "[\\w.-]{0,50}?(?:sentry)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 3, ["sentry"]],
  ["sentry-user-token", "\\b(sntryu_[a-f0-9]{64})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3.5, ["sntryu_"]],
  ["settlemint-personal-access-token", "\\b(sm_pat_[a-zA-Z0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["sm_pat"]],
  ["settlemint-application-access-token", "\\b(sm_aat_[a-zA-Z0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["sm_aat"]],
  ["settlemint-service-access-token", "\\b(sm_sat_[a-zA-Z0-9]{16})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 3, ["sm_sat"]],
  ["shippo-api-token", "\\b(shippo_(?:live|test)_[a-fA-F0-9]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["shippo_"]],
  ["shopify-shared-secret", "shpss_[a-fA-F0-9]{32}", "", 2, ["shpss_"]],
  ["shopify-access-token", "shpat_[a-fA-F0-9]{32}", "", 2, ["shpat_"]],
  ["shopify-custom-access-token", "shpca_[a-fA-F0-9]{32}", "", 2, ["shpca_"]],
  ["shopify-private-app-access-token", "shppa_[a-fA-F0-9]{32}", "", 2, ["shppa_"]],
  ["sidekiq-secret", "[\\w.-]{0,50}?(?:BUNDLE_ENTERPRISE__CONTRIBSYS__COM|BUNDLE_GEMS__CONTRIBSYS__COM)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-f0-9]{8}:[a-f0-9]{8})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["bundle_enterprise__contribsys__com","bundle_gems__contribsys__com"]],
  ["sidekiq-sensitive-url", "\\bhttps?://([a-f0-9]{8}:[a-f0-9]{8})@(?:gems\\.contribsys\\.com|enterprise\\.contribsys\\.com)(?:[\\/|\\#|\\?|:]|$)", "i", 0, ["gems.contribsys.com","enterprise.contribsys.com"]],
  ["slack-webhook-url", "(?:https?://)?hooks\\.slack\\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}", "", 0, ["hooks.slack.com"]],
  ["square-access-token", "\\b((?:EAAA|sq0atp-)[\\w-]{22,60})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["sq0atp-","eaaa"]],
  ["square-secret", "\\b(sq0csp-[\\w-]{43})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["sq0csp-"]],
  ["stripe-access-token", "\\b((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "", 2, ["sk_test","sk_live","sk_prod","rk_test","rk_live","rk_prod"]],
  ["microsoft-teams-webhook", "https://[a-z0-9]+\\.webhook\\.office\\.com/webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}", "", 0, ["webhook.office.com","webhookb2","incomingwebhook"]],
  ["travisci-access-token", "[\\w.-]{0,50}?(?:travis)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{22})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["travis"]],
  ["trello-access-token", "[\\w.-]{0,50}?(?:trello)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z-0-9]{32})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["trello"]],
  ["twilio-api-key", "SK[0-9a-fA-F]{32}", "", 3, ["sk"]],
  ["twitch-api-token", "[\\w.-]{0,50}?(?:twitch)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{30})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["twitch"]],
  ["twitter-api-key", "[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{25})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["twitter"]],
  ["twitter-api-secret", "[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{50})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["twitter"]],
  ["twitter-bearer-token", "[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(A{22}[a-zA-Z0-9%]{80,100})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["twitter"]],
  ["twitter-access-token", "[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([0-9]{15,25}-[a-zA-Z0-9]{20,40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["twitter"]],
  ["twitter-access-secret", "[\\w.-]{0,50}?(?:twitter)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{45})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["twitter"]],
  ["typeform-api-token", "[\\w.-]{0,50}?(?:typeform)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(tfp_[a-z0-9\\-_\\.=]{59})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["tfp_"]],
  ["yandex-aws-access-token", "[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(YC[a-zA-Z0-9_\\-]{38})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["yandex"]],
  ["yandex-api-key", "[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(AQVN[A-Za-z0-9_\\-]{35,38})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["yandex"]],
  ["yandex-access-token", "[\\w.-]{0,50}?(?:yandex)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}(t1\\.[A-Z0-9a-z_-]+[=]{0,2}\\.[A-Z0-9a-z_-]{86}[=]{0,2})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["yandex"]],
  ["zendesk-secret-key", "[\\w.-]{0,50}?(?:zendesk)(?:[ \\t\\w.-]{0,20})[\\s'\\\"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60'\\\"\\s=]{0,5}([a-zA-Z0-9]{40})(?:[\\x60'\\\"\\s;]|\\\\[nr]|$)", "i", 0, ["zendesk"]],
];

function shannon(s) {
  const freq = Object.create(null);
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const k in freq) { const p = freq[k] / s.length; h -= p * Math.log2(p); }
  return h;
}

const RULES = RAW.map(([id, source, flags, entropy, keywords]) => {
  let re = null;
  try { re = new RegExp(source, flags.includes("g") ? flags : flags + "g"); } catch (e) { throw new Error("secret-guard: provider rule " + id + " failed to compile: " + e.message); }
  return { id, re, entropy, keywords: keywords || [] };
});
// A rule that cannot compile is a build error, not a rule to skip. Dropping it silently reduced
// detector coverage while the hook went on reporting clean — the opposite of failing closed.
if (RULES.length !== RAW.length) {
  throw new Error("secret-guard: " + (RAW.length - RULES.length) + " provider rules failed to load");
}

// Longest chunk scanned in one pass. Credentials are far shorter; longer lines
// are minified bundles or blobs, and are walked in overlapping windows so a
// secret inside one is still found.
const MAX_LINE = 4096;
const WINDOW_OVERLAP = 256;
// Above MAX_LINE the text is walked line by line, which is what keeps a minified bundle from
// turning into a quadratic scan — but it also means a rule whose match must cross a line break can
// never fire there. `private-key` is exactly that shape (BEGIN / base64 body / END), so a normal PEM
// block went undetected by this table whenever the surrounding file was larger than 4 KiB.
// Rules that can span lines are therefore scanned separately, over windows of the whole text rather
// than per line. The window is still bounded: an unterminated BEGIN marker would otherwise scan to
// end of input from every occurrence.
const MULTILINE_WINDOW = 256 * 1024;
const MULTILINE_OVERLAP = 16 * 1024;
// A class that can match a newline, quantified so the match itself can cross one. Matching the
// quantifier matters: the bounded `[\s'"]{0,3}` separators that most key=value rules use cannot
// carry a credential across a line, and pulling all 120 of those onto the whole-text path would
// undo the per-line performance guard. On the current table this selects `private-key` alone.
const SPANS_LINES_RE = /\[[^\]]*(\\s|\\S)[^\]]*\](\{\s*(\d{2,}|[89])\s*,|\+|\*|\{\d*,\})/;
const SINGLE_LINE_RULES = RULES.filter((r) => !SPANS_LINES_RE.test(r.re.source));
const MULTILINE_RULES = RULES.filter((r) => SPANS_LINES_RE.test(r.re.source));

function scanChunk(text, baseOffset, rules) {
  const lower = text.toLowerCase();
  const hits = [];
  for (const rule of rules || RULES) {
    // Upstream prefilter: skip the regex entirely unless a keyword is present.
    if (rule.keywords.length) {
      let seen = false;
      for (const k of rule.keywords) { if (lower.includes(k)) { seen = true; break; } }
      if (!seen) continue;
    }
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text)) !== null) {
      if (m[0] === "") { rule.re.lastIndex++; continue; }
      let secret = m[0];
      for (let i = 1; i < m.length; i++) if (m[i]) { secret = m[i]; break; }
      if (rule.entropy && shannon(secret) < rule.entropy) continue;
      const secretOffset = Math.max(0, m[0].indexOf(secret));
      hits.push({ id: rule.id, index: baseOffset + m.index + secretOffset, text: m[0], secret });
    }
  }
  return hits;
}

function scanAll(text) {
  const hits = [];
  if (text.length <= MAX_LINE) hits.push(...scanChunk(text, 0));
  let offset = 0;
  if (text.length > MAX_LINE) {
    for (const line of text.split("\n")) {
      if (line.length <= MAX_LINE) {
        hits.push(...scanChunk(line, offset, SINGLE_LINE_RULES));
      } else {
        for (let i = 0; i < line.length; i += MAX_LINE - WINDOW_OVERLAP) {
          hits.push(...scanChunk(line.slice(i, i + MAX_LINE), offset + i, SINGLE_LINE_RULES));
        }
      }
      offset += line.length + 1;
    }
    // Newline-spanning rules get the unsplit text, in bounded overlapping windows.
    if (MULTILINE_RULES.length) {
      const step = MULTILINE_WINDOW - MULTILINE_OVERLAP;
      for (let i = 0; i < text.length; i += step) {
        hits.push(...scanChunk(text.slice(i, i + MULTILINE_WINDOW), i, MULTILINE_RULES));
      }
    }
  }
  const seen = new Set();
  return hits
    .sort((a, b) => a.index - b.index || a.id.localeCompare(b.id))
    .filter((hit) => {
      const key = hit.id + "\0" + hit.index + "\0" + hit.secret;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
}

function scan(text, isPlaceholder) {
  for (const hit of scanAll(text)) {
    if (!isPlaceholder || !isPlaceholder(hit.secret)) return hit;
  }
  return null;
}

// The size the generator emitted, written as a literal. RULES.length is derived from the array, so
// comparing it against itself proves nothing; a truncated file has fewer rules AND a smaller array,
// and only a fixed expectation catches that. Regenerating the table updates this number.
const EXPECTED_RULES = 172;
if (RULES.length !== EXPECTED_RULES) {
  throw new Error("secret-guard: rules-gitleaks.js holds " + RULES.length + " rules, expected " + EXPECTED_RULES);
}
module.exports = { RULES, scan, scanAll, count: RULES.length, expected: EXPECTED_RULES };

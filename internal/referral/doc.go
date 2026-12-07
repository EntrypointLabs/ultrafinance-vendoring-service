// Package referral lets a business run a referral program in its app: the rules it pays referrals under, the
// codes its customers share and who referred whom.
//
// # How it works
//
// There are three things, each stored per app:
//
//   - Settings are the business's rules: whether referrals are on, whether UltraFinance pays rewards into the
//     customer's balance (auto) or tells the business to pay them itself (business), how many days a reward is
//     held before it is paid, the referrer's share of the trading fee its referees pay and for how long, the
//     discount a referee gets on that fee and for how long, fixed bonuses for signing up, a first deposit and a
//     first trade and who gets them, and caps per referrer (for life) and per app (per calendar month). Each save
//     adds a new numbered version and old versions are never edited. Saving the same rules again adds nothing.
//   - A code is what a customer shares. Each customer can have one auto code, made up on first request. The
//     business can add custom codes, such as a vanity code for an influencer, with their own rates and a use
//     limit. Codes are unique per app ignoring case and are never reused, even once disabled.
//   - A referral links a referee to the customer whose code they used. It is made once, records the settings
//     version in force, and never moves to another referrer. Only the direct referrer earns. A customer cannot
//     use their own code, and two customers cannot refer each other. When the business passes the sign-up
//     address or device id and either was already seen with the same referrer, the referral waits in review
//     for an operator to approve or void it. Void is final.
//
// The wallet service reads these tables to work out and pay rewards and to give referees their discount; the
// rewards themselves live there.
//
// Saving settings needs an admin with a second factor; approving and voiding referrals needs an operator. The
// business's servers manage codes and referrals with a secret API key that holds the referral read or write
// scope. Platform staff can list an app's codes and referrals with a live access grant.
//
// Writes are safe to repeat. Every write carries a retry key, codes and referrals are unique where they must
// be, inserts skip a row that already exists and return it, and each change locks its row and saves only while
// the status is the one it read. A repeat changes nothing and writes no second audit event or webhook.
package referral

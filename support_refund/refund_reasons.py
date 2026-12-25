# -*- coding: utf-8 -*-
"""退款理由池：每次 refund_agent 运行随机抽一个（默认均匀分布）。

格式: (tag, text)
text 是顾客口吻的英文理由，AI 被要求只围绕抽中的这一条来回答。
新增理由只要往列表末尾追加即可；tag 必须唯一。
"""

REASONS = [
    # ---------------- 误购 / 非本意购买 (accidental) ----------------
    ("accidental_purchase_misclick",
     "I accidentally clicked the upgrade button while browsing the pricing page and completed a purchase I never intended to make. "
     "I noticed right away, have barely used the subscription, and already cancelled it. Please refund the charge to my original payment method."),
    ("pocket_purchase",
     "My phone was unlocked in my pocket and somehow completed the subscription purchase by itself. I did not intend to buy anything, "
     "did not use the subscription, and cancelled it as soon as I saw the charge. Please refund it to my original payment method."),
    ("toddler_phone_purchase",
     "My young child was playing with my phone and accidentally completed the subscription purchase. I never authorized it, have not used it, "
     "and cancelled it immediately. Please reverse the charge to my original payment method."),
    ("autofill_saved_card",
     "The checkout page had my card saved and I accidentally confirmed payment without meaning to subscribe. I did not intend to make this purchase, "
     "never used the paid features, and cancelled right away. Please refund the charge to my original payment method."),
    ("one_click_upgrade_mistake",
     "I tapped the one-click upgrade prompt by mistake while trying to dismiss it. I did not mean to subscribe, I have not used the plan, "
     "and I cancelled it within minutes. Please refund the charge to my original payment method."),
    ("confused_upgrade_with_free_feature",
     "I thought that button would unlock a free feature, not start a paid subscription. I never intended to buy a plan and did not use any paid features. "
     "Once I realized it was a subscription I cancelled it. Please refund the charge to my original payment method."),
    ("double_tap_subscribe",
     "I was only trying to view the plan details and a double tap submitted the subscription order. I did not intend to purchase, have not used it, "
     "and cancelled it right away. Please refund the charge to my original payment method."),
    ("accidental_trial_conversion",
     "I signed up for what I believed was a free trial and did not realize it would convert into a paid subscription. I did not use the paid plan "
     "and cancelled as soon as the charge appeared. Please refund the charge to my original payment method."),
    ("wrong_account_purchase",
     "I subscribed on the wrong ChatGPT account by mistake; my main account is a different one and I have not used this subscription at all. "
     "I cancelled it as soon as I noticed. Please refund the charge to my original payment method."),
    ("old_account_reactivated",
     "I logged into an old account and accidentally resubscribed on it instead of my current account. I have not used this subscription "
     "and cancelled it immediately. Please refund the charge to my original payment method."),
    ("gift_purchase_mistake",
     "I meant to buy a subscription as a gift for someone else, but it was applied to my own account instead. I have not used it and cancelled it "
     "right away. Please refund the charge to my original payment method."),
    ("meant_credits_not_subscription",
     "I intended to buy a one-time credit pack, not a recurring subscription. I realized the mistake immediately, have not used the subscription, "
     "and cancelled it. Please refund the charge to my original payment method."),
    ("second_plan_already_subscribed",
     "I already had a subscription on another account and accidentally bought a second one here. This second subscription has never been used "
     "and I cancelled it right away. Please refund the duplicate purchase to my original payment method."),

    # ---------------- 未使用 / 不需要 (unused) ----------------
    ("never_used_after_purchase",
     "I subscribed but never actually used the service at all. I cancelled the subscription as soon as I realized I would not use it. "
     "Please refund the charge to my original payment method."),
    ("opened_once_then_cancelled",
     "I only opened the app once right after subscribing and never used the paid features. I cancelled the same day. "
     "Please refund the charge to my original payment method."),
    ("no_time_busy_work",
     "I have been completely swamped with work since subscribing and have not had any time to use the service. I cancelled it unused. "
     "Please refund the charge to my original payment method."),
    ("bought_for_deadline_then_finished",
     "I subscribed only to get through an urgent deadline and finished it the same day, so the paid plan was not needed afterwards. "
     "I cancelled it and did not use it further. Please refund the charge to my original payment method."),
    ("project_cancelled_unused",
     "The project I subscribed for was cancelled right after I purchased the plan, so I never actually used the subscription. "
     "I cancelled it immediately. Please refund the charge to my original payment method."),
    ("travel_could_not_use",
     "I subscribed right before a long trip and never got to use the service at all while I was away. I cancelled it as soon as I got back. "
     "Please refund the charge to my original payment method."),
    ("forgot_i_subscribed",
     "I completely forgot that I had subscribed and never used the service once. When I saw the charge I cancelled the subscription immediately. "
     "Please refund it to my original payment method."),
    ("used_only_free_features",
     "I only used the free features and never touched any of the paid features. I cancelled the subscription as soon as I noticed the charge. "
     "Please refund it to my original payment method."),
    ("unused_after_upgrade",
     "I upgraded my plan by mistake but kept using only the free features the whole time. I cancelled the upgrade and have not used it. "
     "Please refund the charge to my original payment method."),
    ("subscription_for_single_task",
     "I only needed the subscription for a single small task that I finished within an hour, so I did not use it afterwards. "
     "I cancelled it the same day. Please refund the charge to my original payment method."),
    ("illness_no_use",
     "I fell ill shortly after subscribing and could not use the service at all. I cancelled the subscription while recovering. "
     "Please refund the charge to my original payment method."),
    ("duplicate_subscription_one_unused",
     "I ended up with two active subscriptions by accident and never used this one at all. I cancelled it as soon as I noticed. "
     "Please refund the charge to my original payment method."),

    # ---------------- 试用 / 自动续费 / 取消 (renewal) ----------------
    ("forgot_to_cancel_before_renewal",
     "I forgot to cancel before the renewal date. The subscription renewed unexpectedly and I have not used the service at all since the renewal. "
     "I cancelled it immediately after noticing the charge. Please refund the renewal to my original payment method."),
    ("trial_reminder_missed",
     "I missed the reminder that my free trial was ending, so it turned into a paid subscription without me realizing. I did not use the paid plan "
     "and cancelled right away. Please refund the charge to my original payment method."),
    ("trial_converted_unexpectedly",
     "My trial converted to a paid subscription unexpectedly and I was not aware it would happen automatically. I have not used the paid features "
     "and cancelled it the same day. Please refund the charge to my original payment method."),
    ("forgot_annual_renewal_date",
     "I did not realize my annual renewal date had come around and was charged for another full year. I have not used the service since the renewal "
     "and cancelled it immediately. Please refund the annual charge to my original payment method."),
    ("unexpected_annual_renewal",
     "My subscription renewed for a full year unexpectedly. I had assumed it would renew monthly or not at all, and I have not used it since. "
     "I cancelled it right away. Please refund the annual charge to my original payment method."),
    ("renewed_while_account_inactive",
     "My subscription renewed while I was not using the account at all. I had been inactive for the whole previous period and cancelled as soon as "
     "I saw the new charge. Please refund the renewal to my original payment method."),
    ("cancelled_but_still_charged",
     "I cancelled my subscription before the renewal date, but I was still charged for another period. I did not have an active subscription then "
     "and have not used the service since. Please refund this charge to my original payment method."),
    ("cancellation_request_not_processed",
     "I submitted a cancellation request before the renewal date, but it seems it was never processed and I was charged again. I have not used "
     "the service after the renewal. Please refund the charge to my original payment method."),
    ("thought_cancelled_via_app_store",
     "I thought I had already cancelled the subscription through my app store settings, but I was still charged here. I have not used the service "
     "since and cancelled everything now. Please refund the charge to my original payment method."),
    ("thought_cancel_confirmed",
     "I clicked cancel and the page indicated my subscription would end, but it renewed anyway. I did not use the service after that and cancelled "
     "again right away. Please refund the renewal charge to my original payment method."),
    ("downgrade_left_old_plan_renewing",
     "I thought I had switched away from the paid plan, but the old plan renewed anyway because it had not been properly cancelled. I have not used "
     "it since. Please refund the renewal to my original payment method."),
    ("upgrade_close_to_renewal_double",
     "I upgraded shortly before my renewal date and was charged for both the old and the new plan for the same period. I only needed one plan and "
     "have not used the duplicate. Please refund the double charge to my original payment method."),
    ("price_increase_unexpected",
     "My subscription renewed at a much higher price than I had been paying, and I did not expect or agree to that price. I have not used the service "
     "since the renewal and cancelled it. Please refund the charge to my original payment method."),
    ("renewal_after_free_offer_ended",
     "A free introductory offer ended and the subscription auto-renewed at full price without me noticing. I did not use the paid period and cancelled "
     "it at once. Please refund the charge to my original payment method."),
    ("renewed_after_i_stopped_using",
     "I had stopped using the service weeks before the renewal, and the subscription renewed anyway. I had no intention of continuing and have not "
     "used it since. I cancelled right away. Please refund the renewal to my original payment method."),
    ("annual_auto_renewal_forgot",
     "I forgot that my plan was set to auto-renew annually and was charged the full year. I have not used the service since the renewal and cancelled "
     "it immediately. Please refund the charge to my original payment method."),

    # ---------------- 重复扣款 / 账单问题 (billing) ----------------
    ("duplicate_charge_same_card",
     "I was charged twice for the same subscription period. There is a duplicate charge on my card for a subscription I only meant to buy once. "
     "I have not used the extra subscription and cancelled it. Please reverse the duplicate charge to my original payment method."),
    ("payment_page_error_retry_double",
     "The payment page showed an error, so I tried again and both attempts ended up charging my card. I only wanted one subscription and have not used "
     "the duplicate. Please refund the extra charge to my original payment method."),
    ("double_billed_upgrade_proration",
     "When I upgraded my plan I was billed twice for overlapping periods, once for the old plan and once for the new one. I only used one plan. "
     "Please refund the duplicated portion to my original payment method."),
    ("charged_full_price_discount_lost",
     "I was charged the full price even though I was supposed to have a discount applied to my first payment. I did not receive the discount and "
     "cancelled the subscription. Please refund the overpaid amount to my original payment method."),
    ("overcharged_wrong_amount",
     "The amount charged to my card was higher than the price shown to me at checkout. I did not agree to the larger charge and have not used the "
     "subscription. Please refund the difference to my original payment method."),
    ("currency_conversion_overcharge",
     "I was charged much more than the listed price because of an unexpected currency conversion. The final amount was not what I agreed to pay, "
     "and I have not used the subscription. Please refund the charge to my original payment method."),
    ("tax_or_vat_incorrect",
     "An unexpected tax or VAT amount was added to my subscription charge that should not apply to me. I did not agree to this total and have not used "
     "the subscription. Please refund the charge to my original payment method."),
    ("paid_but_plan_not_updated",
     "I paid for the subscription but my account was never upgraded and still shows the free plan. I did not receive what I paid for and have not been "
     "able to use the paid features. Please refund the charge to my original payment method."),
    ("charged_after_downgrade_request",
     "I requested a downgrade to the free plan but was still charged for the paid plan. The downgrade apparently did not take effect. I have not used "
     "the paid features since. Please refund the charge to my original payment method."),
    ("full_period_charged_used_one_day",
     "I was charged for a full billing period but only used the service for a single day before cancelling. I would like the unused portion of the "
     "charge refunded to my original payment method."),
    ("unexpected_total_at_checkout",
     "The final total at checkout was different from the price advertised on the plan page. I did not intend to pay this amount and cancelled the "
     "subscription as soon as I saw it. Please refund the charge to my original payment method."),
    ("duplicate_charge_after_plan_change",
     "After changing my plan I noticed two charges for the same month on my card. I only meant to have one active subscription. "
     "Please reverse the extra charge to my original payment method."),
    ("invoice_amount_mismatch",
     "The amount on the invoice does not match the amount that was actually deducted from my card. I was charged more than I agreed to and have not "
     "used the subscription. Please refund the overcharge to my original payment method."),
    ("charged_twice_after_error_message",
     "I received an error message saying the payment had failed, but my card was charged twice anyway. I only intended one purchase and have not used "
     "the subscription. Please refund the duplicate charge to my original payment method."),

    # ---------------- 技术问题 / 无法使用 (tech) ----------------
    ("login_loop_could_not_access",
     "After paying I got stuck in a login loop and could never actually access the paid subscription. I tried everything and still could not use it, "
     "so I cancelled it. Please refund the charge to my original payment method."),
    ("features_not_loading",
     "I subscribed but the paid features would not load at all for me. I could not use what I paid for and cancelled it the same day. "
     "Please refund the charge to my original payment method."),
    ("chat_errors_after_upgrade",
     "Immediately after upgrading, every chat request started returning errors. The service was unusable for me, so I cancelled the subscription. "
     "Please refund the charge to my original payment method."),
    ("upgrade_pending_after_payment",
     "My payment went through but the upgrade stayed pending and never activated. I could not use the paid features at all and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("subscription_not_activated",
     "I was charged but the subscription was never activated on my account. I received nothing for my payment and cancelled. "
     "Please refund the charge to my original payment method."),
    ("app_crash_using_paid_features",
     "The app crashes every time I try to use the paid features. I could not use the subscription at all and cancelled it right away. "
     "Please refund the charge to my original payment method."),
    ("advanced_models_unavailable",
     "After subscribing, the advanced models I paid for were not available in my account. I could not use the main reason I subscribed and cancelled. "
     "Please refund the charge to my original payment method."),
    ("region_not_supported",
     "I paid for the subscription but then found out the service is not supported in my region. I could not use it at all and cancelled immediately. "
     "Please refund the charge to my original payment method."),
    ("account_locked_could_not_use",
     "My account was locked right after the payment and I was unable to access the subscription. I cancelled it without being able to use it. "
     "Please refund the charge to my original payment method."),
    ("two_factor_lockout_no_use",
     "I got locked out by a two-factor authentication problem right after paying and could not access the subscription at all. I cancelled it. "
     "Please refund the charge to my original payment method."),
    ("network_restricted_could_not_use",
     "The network I depend on blocks the service, so after subscribing I could not use it at all. I cancelled the subscription the same day. "
     "Please refund the charge to my original payment method."),
    ("device_incompatible_could_not_use",
     "After paying I discovered my device is incompatible and I could not use the subscription at all. I cancelled it immediately. "
     "Please refund the charge to my original payment method."),
    ("service_outage_during_use",
     "The service was down for almost my entire subscription period and I could barely use it. I cancelled it and would like my payment back. "
     "Please refund the charge to my original payment method."),
    ("error_after_payment_no_access",
     "I received an error page right after payment and never got access to the plan. I have not been able to use the subscription and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("workspace_deactivated_by_admin",
     "The workspace I subscribed through was deactivated by its admin shortly after my payment, so I could not use the plan at all. "
     "Please refund the charge to my original payment method."),
    ("voice_feature_unusable",
     "I subscribed mainly for the voice feature, but it does not work at all on my account. I could not use the thing I paid for and cancelled. "
     "Please refund the charge to my original payment method."),

    # ---------------- 买错套餐 / 档位 (plan) ----------------
    ("meant_plus_bought_pro",
     "I bought the wrong plan. I only wanted Plus, but I clicked the wrong option and ended up on the much more expensive Pro plan. "
     "I noticed right away, barely used it, and cancelled it. Please refund the charge to my original payment method."),
    ("meant_plus_bought_team",
     "I meant to buy a Plus plan for myself but accidentally selected the Team/Business plan. I have not used it and cancelled it right away. "
     "Please refund the charge to my original payment method."),
    ("meant_monthly_bought_annual",
     "I meant to subscribe monthly but accidentally selected the annual plan. I cannot use a full year of service and noticed the mistake immediately. "
     "I cancelled the subscription. Please refund the charge to my original payment method."),
    ("meant_annual_bought_monthly",
     "I intended to get the annual plan with the yearly price but accidentally ended up on the monthly plan being billed at the higher monthly rate. "
     "I cancelled the subscription right away. Please refund the charge to my original payment method."),
    ("meant_business_bought_plus",
     "I meant to purchase the Business/Team plan for my company, but I accidentally bought a personal Plus plan instead. The plan does not fit my needs "
     "and I have not used it. I cancelled it immediately. Please refund the charge to my original payment method."),
    ("team_multiseat_by_mistake",
     "I accidentally selected multiple seats on the Team plan instead of just one. I only needed a single seat and have not used the extra seats. "
     "I cancelled the subscription right away. Please refund the charge to my original payment method."),
    ("upgraded_higher_tier_by_mistake",
     "I accidentally upgraded to a higher tier than I need. I only wanted a modest plan, I have not used the higher-tier features, and I cancelled it "
     "as soon as I noticed. Please refund the charge to my original payment method."),
    ("bought_pro_not_needed",
     "I only need Plus-level usage but I accidentally bought the Pro plan. The extra capacity is far beyond anything I use. I have not made use of it "
     "and cancelled the subscription. Please refund the charge to my original payment method."),
    ("bought_plus_work_provided_team",
     "I bought a Plus plan for work, and my employer provided a Team account the next day. I have not used the Plus plan and cancelled it immediately. "
     "Please refund the charge to my original payment method."),
    ("bought_for_friend_wrong_account",
     "I intended to pay for a friend's account but the subscription was applied to my own account by mistake. I have not used it and cancelled it right away. "
     "Please refund the charge to my original payment method."),
    ("student_discount_confusion",
     "I tried to get the student plan but was charged full price for a regular plan instead. I never got the student price I expected and have not used "
     "the subscription. I cancelled it. Please refund the charge to my original payment method."),
    ("annual_for_short_course",
     "I only needed the service for a two-week course and accidentally chose the annual plan instead of a short monthly one. "
     "I have barely used it and cancelled the subscription. Please refund the charge to my original payment method."),

    # ---------------- 家人 / 未经授权 (family) ----------------
    ("child_accidental_subscription",
     "My child accidentally subscribed using my saved card without my permission. I never authorized this purchase and have not used the subscription. "
     "I cancelled it as soon as I found out. Please reverse the charge on my card."),
    ("spouse_without_consent",
     "My spouse subscribed using my card without asking me. I did not authorize this purchase and never used the subscription. "
     "I cancelled it as soon as I noticed. Please refund the charge to my card."),
    ("sibling_used_saved_card",
     "My sibling used my saved card to subscribe without telling me. I never agreed to this purchase and have not used the subscription at all. "
     "I cancelled it right away. Please refund the charge to my original payment method."),
    ("friend_guest_used_device",
     "A friend who was staying with me used my device and subscribed without asking. I did not authorize the purchase and have never used the subscription. "
     "I cancelled it as soon as I found out. Please refund the charge to my original payment method."),
    ("shared_family_device_purchase",
     "Someone else in my household made this purchase on our shared family device without my knowledge. I never agreed to it and have not used the plan. "
     "I cancelled it immediately. Please refund the charge to my original payment method."),
    ("unauthorized_saved_card_use",
     "My saved card was used for this subscription without my authorization. I did not make this purchase and have not used the service. "
     "I cancelled the subscription as soon as I noticed. Please reverse the charge to my card."),
    ("unrecognized_card_charge",
     "This subscription charge appeared on my card but I do not recognize it and did not authorize it. The account is not mine and I have not used the service. "
     "Please cancel it and reverse the charge to my card."),
    ("stolen_card_details",
     "My card details were used to buy this subscription without my knowledge. This was not an authorized purchase and I have never used the service. "
     "Please cancel the subscription and refund the charge to my card."),
    ("roommate_made_purchase",
     "My roommate made this purchase using my card without asking me. I did not authorize the subscription and have not used it. "
     "I cancelled it as soon as I found out. Please refund the charge to my original payment method."),
    ("elderly_parent_accidental",
     "My elderly parent was using my phone and accidentally subscribed without understanding what it was. I did not authorize the purchase and have not used it. "
     "I cancelled it right away. Please refund the charge to my original payment method."),
    ("teenager_used_card_without_permission",
     "My teenager used my card to subscribe without permission. I never authorized this purchase and have not used the subscription. "
     "I cancelled it immediately after noticing. Please refund the charge to my original payment method."),

    # ---------------- 改变主意 / 质量 / 经济原因 (mind) ----------------
    ("changed_mind_same_day",
     "I changed my mind shortly after subscribing. I have not used the subscription, I cancelled it within the same day, and I would like to withdraw "
     "from the purchase and receive a refund to my original payment method."),
    ("changed_mind_before_using",
     "I changed my mind before ever using the subscription. I cancelled it right away and have not made any use of the paid features. "
     "Please refund the charge to my original payment method."),
    ("not_satisfied_quality",
     "I was not satisfied with the quality of the paid service after trying it briefly. It did not meet my expectations, so I cancelled the subscription "
     "right away. Please refund the charge to my original payment method."),
    ("missing_feature_disappointed",
     "A feature I specifically subscribed for turned out to be missing or much more limited than advertised. I cancelled the subscription shortly after. "
     "Please refund the charge to my original payment method."),
    ("switched_to_competitor",
     "I decided to use a different service instead right after subscribing here. I have barely used this subscription and cancelled it already. "
     "Please refund the charge to my original payment method."),
    ("found_free_alternative",
     "I quickly found a free alternative that covers my needs, so the paid subscription here is not necessary for me. I have not used it and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("impulse_buy_regret",
     "I bought the subscription on impulse and regretted it straight away. I have not used it, and I cancelled it within minutes. "
     "Please refund the charge to my original payment method."),
    ("unexpected_expense_budget",
     "This charge came at a bad time and I cannot fit it into my budget this month. I have not used the subscription and cancelled it right away. "
     "Please refund the charge to my original payment method."),
    ("lost_job_cannot_afford",
     "I lost my job shortly after subscribing and can no longer afford this subscription. I have barely used it and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("student_budget_cannot_afford",
     "I am a student on a tight budget and realised I cannot afford this subscription. I have not used the paid features and cancelled it right away. "
     "Please refund the charge to my original payment method."),
    ("medical_expense_unexpected",
     "I had an unexpected medical expense right after subscribing and need the money back. I have not used the subscription and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("tight_budget_after_bills",
     "After paying my bills this month I realised I cannot afford this subscription. I have not used it and cancelled it immediately. "
     "Please refund the charge to my original payment method."),
    ("graduated_no_longer_needed",
     "I subscribed while studying, but I have now graduated and no longer need the service. I cancelled the subscription and have barely used it. "
     "Please refund the charge to my original payment method."),
    ("job_ended_no_longer_needed",
     "The job I subscribed for has ended, so I no longer need the service. I cancelled the subscription right away and have barely used it. "
     "Please refund the charge to my original payment method."),
    ("temp_project_ended",
     "I subscribed for a temporary project that ended almost immediately. I no longer need the service and cancelled the subscription right away. "
     "Please refund the charge to my original payment method."),
    ("employer_offers_enterprise",
     "I just found out my employer provides an enterprise account, so I no longer need this personal subscription. I have not used it and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("free_version_sufficient",
     "I realised right after subscribing that the free version is enough for my needs. I have not used the paid features and cancelled the subscription. "
     "Please refund the charge to my original payment method."),
    ("family_situation_changed",
     "My family situation changed right after I subscribed and I can no longer use or afford the service. I have not used the subscription and cancelled it. "
     "Please refund the charge to my original payment method."),

    # ---------------- 其它 (misc) ----------------
    ("employer_will_not_reimburse",
     "I bought this subscription expecting my employer to reimburse it, but they refused. I cannot cover the cost myself and have not used the plan. "
     "I cancelled it right away. Please refund the charge to my original payment method."),
    ("team_expense_unapproved",
     "I purchased the subscription for a team expense that was never approved. I have not used the plan and cancelled it immediately. "
     "Please refund the charge to my original payment method."),
    ("wrong_billing_country",
     "The billing country on my purchase was set incorrectly, which changed the price and terms I expected. I did not intend to buy under those terms "
     "and have not used the subscription. I cancelled it. Please refund the charge to my original payment method."),
    ("moved_country_unavailable",
     "I subscribed and then moved to a country where the service is not available. I could not use the subscription at all and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("event_overestimated_usage",
     "I subscribed for a one-off event and overestimated how much I would use it. The event ended the same day and I cancelled the subscription. "
     "Please refund the charge to my original payment method."),
    ("merged_accounts_duplicate_subscription",
     "I merged my accounts and found I had been paying for two subscriptions at once. This one was never used and I cancelled it. "
     "Please refund the charge to my original payment method."),
    ("subscription_transferred_wrong_account",
     "My subscription ended up on the wrong account after a transfer, and I could not use it on the account I actually work on. "
     "I cancelled it right away. Please refund the charge to my original payment method."),
    ("bought_for_single_report",
     "I thought I needed the paid plan for a single report but it turned out I did not, and I never used it. I cancelled the subscription the same day. "
     "Please refund the charge to my original payment method."),
    ("bought_for_friend_never_used",
     "I bought this for a friend but they never used it and decided they did not want it. I cancelled the subscription shortly after. "
     "Please refund the charge to my original payment method."),
    ("realized_trial_not_needed",
     "I signed up thinking I needed the full plan, but realised within minutes that I did not. I have not used any paid features and cancelled it. "
     "Please refund the charge to my original payment method."),
    ("employee_used_company_card_by_mistake",
     "I used the wrong card for this purchase by mistake and need it reversed. I have not used the subscription and cancelled it immediately. "
     "Please refund the charge to my original payment method."),
    ("subscription_for_training_ended",
     "I subscribed for a short training programme that ended almost immediately, and I have not used the plan since. I cancelled the subscription. "
     "Please refund the charge to my original payment method."),
]

"""Hard deterministic signals: request-shaped patterns with negation handling."""

from __future__ import annotations

import unittest

from app import rules


def hits(text: str) -> list[str]:
    return [hit.rule_id for hit in rules.find_hard_signals(text)]


class RequestShapedPositiveTests(unittest.TestCase):
    def test_payment_before_hiring(self) -> None:
        for text in (
            "Before onboarding you must pay the training fee of $85.",
            "Please send the fee to confirm your start date.",
            "A registration fee is required for all applicants.",
            "You will make an upfront payment of $40.",
            "The role requires a placement fee.",
        ):
            with self.subTest(text=text):
                self.assertIn("hard.upfront_payment", hits(text))

    def test_money_movement(self) -> None:
        for text in (
            "You will receive the payment and forward the funds to our partner.",
            "Deposit the check and transfer the money minus your commission.",
            "Kindly forward this payment to the account below.",
            "They asked me to forward the funds to a wallet.",
            "We need you to receive the payment and send it on.",
        ):
            with self.subTest(text=text):
                self.assertIn("hard.money_movement", hits(text))

    def test_an_employer_describing_its_own_payroll_is_not_an_ask(self) -> None:
        for text in (
            "We will deposit the funds on the 28th of each month.",
            "Our finance team will process the payment once onboarding is complete.",
            "The company will transfer the payment after your first month.",
        ):
            with self.subTest(text=text):
                self.assertEqual(hits(text), [])

    def test_pay_to_withdraw_and_task_schemes(self) -> None:
        for text in (
            "Complete tasks, then top up your account to unlock pay to withdraw.",
            "You earn a task commission on every order.",
            "Recharge your account to upgrade to VIP level.",
        ):
            with self.subTest(text=text):
                self.assertIn("hard.task_deposit", hits(text))

    def test_credential_and_banking_requests(self) -> None:
        for text in (
            "Send your bank account details so we can process your salary.",
            "Kindly share the OTP sent to your phone.",
            "Reply with the verification code to activate your account.",
            "Provide your card number for the equipment deposit.",
        ):
            with self.subTest(text=text):
                self.assertIn("hard.sensitive_data_request", hits(text))

    def test_each_rule_fires_at_most_once(self) -> None:
        self.assertEqual(hits("pay the training fee, pay the application fee, pay the placement fee"), ["hard.upfront_payment"])


class MentionIsNotARequestTests(unittest.TestCase):
    def test_mentions_without_an_ask_do_not_fire(self) -> None:
        for text in (
            "Salary is paid to your bank account monthly.",
            "There is no application fee of any kind.",
            "The training is free and provided by the company.",
            "You will update your password on first login.",
            "Please enter the verification code on the secure portal.",
            "The training fee is covered in full by the employer.",
        ):
            with self.subTest(text=text):
                self.assertEqual(hits(text), [])

    def test_negated_asks_do_not_fire(self) -> None:
        for text in (
            "We never ask for your password or one-time code.",
            "We do not charge any training fee.",
            "No upfront payment is needed to start.",
            "You will not be required to pay a fee.",
        ):
            with self.subTest(text=text):
                self.assertEqual(hits(text), [])

    def test_negation_in_another_clause_does_not_cancel_a_real_ask(self) -> None:
        self.assertIn(
            "hard.upfront_payment",
            hits("We do not charge fees for the interview, but you must pay a $50 training fee before onboarding."),
        )

    def test_empty_input(self) -> None:
        self.assertEqual(rules.find_hard_signals(""), [])
        self.assertEqual(rules.find_hard_signals("   \n "), [])


class NegationWindowTests(unittest.TestCase):
    def test_same_clause_counts(self) -> None:
        self.assertTrue(rules.is_negated("there is no upfront payment", len("there is no upfront")))

    def test_previous_sentence_does_not_count(self) -> None:
        text = "We have no fees. An upfront payment is required."
        self.assertFalse(rules.is_negated(text, text.index("upfront")))

    def test_comma_starts_a_new_clause(self) -> None:
        text = "no fees, upfront payment required"
        self.assertFalse(rules.is_negated(text, text.index("upfront")))

    def test_far_away_cue_does_not_count(self) -> None:
        text = "no " + "word " * 30 + "upfront payment"
        self.assertFalse(rules.is_negated(text, text.index("upfront")))


class RuleMetadataTests(unittest.TestCase):
    def test_every_hard_rule_has_an_explanation_and_limitations(self) -> None:
        for rule in rules.HARD_RULES:
            with self.subTest(rule=rule.rule_id):
                self.assertTrue(rule.explanation)
                self.assertIn("does not establish fraud", rule.limitations)

    def test_rule_ids_are_unique(self) -> None:
        ids = [rule.rule_id for rule in rules.HARD_RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_hit_excerpts_are_short(self) -> None:
        for hit in rules.find_hard_signals("x" * 500 + " please pay the training fee " + "y" * 500):
            self.assertLessEqual(len(hit.matched), 140)


if __name__ == "__main__":
    unittest.main()

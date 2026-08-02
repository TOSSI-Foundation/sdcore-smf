// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0

package qos

import (
	"github.com/omec-project/openapi/v2/models"
)

type PccRulesUpdate struct {
	add, mod, del map[string]*models.PccRule
}

// SMFDBG2: additive debug helper - counts of add/mod/del PCC rules.
func (u *PccRulesUpdate) DbgCounts() (int, int, int) {
	if u == nil {
		return 0, 0, 0
	}
	return len(u.add), len(u.mod), len(u.del)
}

func GetPccRulesUpdate(pcfPccRules map[string]models.PccRule, ctxtPccRules map[string]*models.PccRule) *PccRulesUpdate {
	if len(pcfPccRules) == 0 {
		return nil
	}

	change := PccRulesUpdate{
		add: make(map[string]*models.PccRule),
		mod: make(map[string]*models.PccRule),
		del: make(map[string]*models.PccRule),
	}

	// Compare against Ctxt rules to get added or modified rules
	for name, pcfRule := range pcfPccRules {
		rule := pcfRule
		// if pcfRule is nil then it need to be deleted
		if rule.GetPccRuleId() == "" {
			change.del[name] = &rule // nil
			continue
		}

		// match against SM ctxt Rules for add/mod
		if ctxtrule := ctxtPccRules[name]; ctxtrule == nil {
			change.add[name] = &rule
		} else if GetPccRuleChanges(&rule, ctxtrule) {
			change.mod[name] = &rule
		}
	}

	// Rules present in SM context but ABSENT from the received decision => deleted.
	// This PCF signals removal by dropping the rule from the decision map (not by
	// sending it as a null rule), so we must scan the context; otherwise the voice
	// rule lingers -> next call sees add=0 -> empty modification -> 580 -> must toggle.
	for name, ctxtrule := range ctxtPccRules {
		if _, present := pcfPccRules[name]; !present {
			r := *ctxtrule
			change.del[name] = &r
		}
	}

	return &change
}

func CommitPccRulesUpdate(smCtxtPolData *SmCtxtPolicyData, update *PccRulesUpdate) {
	// Iterate through Add/Mod/Del rules

	// Add new Rules
	if len(update.add) > 0 {
		for name, rule := range update.add {
			smCtxtPolData.SmCtxtPccRules.PccRules[name] = rule
		}
	}

	// Mod rules
	// TODO

	// Del Rules
	if len(update.del) > 0 {
		for name := range update.del {
			delete(smCtxtPolData.SmCtxtPccRules.PccRules, name)
		}
	}
}

// Get the difference between 2 pcc rules
func GetPccRuleChanges(s, d *models.PccRule) bool {
	// TODO
	return false
}

func (upd *PccRulesUpdate) GetAddPccRuleUpdate() map[string]*models.PccRule {
	return upd.add
}

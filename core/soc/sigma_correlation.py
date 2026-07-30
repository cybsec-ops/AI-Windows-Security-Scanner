import yaml


############################################################
# MATCH EVENT AGAINST SIGMA RULES
############################################################

def sigma_match(event, sigma_rules):

    matches = []

    for rule in sigma_rules:

        try:

            detection = rule.get("detection", {})

            selection = detection.get("selection", {})

            condition = detection.get("condition", "selection")


            rule_match = True


            for field, expected_value in selection.items():

                actual_value = event.get(field)


                if actual_value is None:

                    rule_match = False

                    break


                # string contains match
                if isinstance(expected_value, str):

                    if expected_value.lower() not in str(actual_value).lower():

                        rule_match = False

                        break


                # list match
                elif isinstance(expected_value, list):

                    if actual_value not in expected_value:

                        rule_match = False

                        break


            if rule_match:

                matches.append({

                    "title": rule.get("title"),

                    "id": rule.get("id"),

                    "level": rule.get("level"),

                    "description": rule.get("description")

                })


        except Exception as e:

            print("Sigma error:", e)


    return matches
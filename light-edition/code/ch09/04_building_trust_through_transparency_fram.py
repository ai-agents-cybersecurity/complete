# Pseudocode for counterfactuals
import dice_ml as dice

d = dice.Data(dataframe=X_train.join(y_train), continuous_features=['writes_per_min'], outcome_name='label')
m = dice.Model(model=model, backend='sklearn')
exp = dice.Dice(d, m)
cf_examples = exp.generate_counterfactuals(sample.to_frame().T, total_CFs=3, desired_class='benign')
cf_examples.to_json()

import tensorflow as tf
from cnn_model import build_model


IMAGE_SIZE = (256,256)
BATCH_SIZE = 32


train_data = tf.keras.preprocessing.image_dataset_from_directory(

    "../../dataset_images",

    validation_split=0.2,

    subset="training",

    seed=123,

    image_size=IMAGE_SIZE,

    batch_size=BATCH_SIZE,

    color_mode="grayscale"

)


val_data = tf.keras.preprocessing.image_dataset_from_directory(

    "../../dataset_images",

    validation_split=0.2,

    subset="validation",

    seed=123,

    image_size=IMAGE_SIZE,

    batch_size=BATCH_SIZE,

    color_mode="grayscale"

)


model = build_model()


model.fit(

    train_data,

    validation_data=val_data,

    epochs=10

)


model.save("../ml_model/cnn_model.h5")


print("CNN model trained")